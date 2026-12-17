package drill

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/opmap"
)

// maxBody limits the requests that the gateway reads into memory.
const maxBody = 64 << 20

// Gateway stands between a recovery path and LocalStack in a local drill. It
// evaluates the blackout policy, because the LocalStack edition that ssc uses
// does not enforce IAM (ADR-0003). It is also the only proxy that the path
// can use, so that nothing reaches the real AWS.
type Gateway struct {
	kb     *kb.KB
	policy *Policy
	proxy  *httputil.ReverseProxy
	server *http.Server
	url    string
	done   chan error

	mu    sync.Mutex
	calls []Observed
}

// Observed is one request that a recovery path made during a drill.
type Observed struct {
	Time      time.Time `json:"time"`
	Service   string    `json:"service,omitempty"`
	Operation string    `json:"operation,omitempty"`
	Action    string    `json:"action,omitempty"`
	Region    string    `json:"region,omitempty"`
	Denied    bool      `json:"denied"`
	// Host is set for attempts to leave LocalStack.
	Host string `json:"host,omitempty"`
	// GlobalEndpoint is set if Host is a global endpoint of AWS.
	GlobalEndpoint bool `json:"globalEndpoint,omitempty"`
}

// Name describes a call the way the graph does.
func (o *Observed) Name() string {
	switch {
	case o.Service != "" && o.Operation != "":
		return o.Service + " " + o.Operation
	case o.Host != "":
		return "connection to " + o.Host
	case o.Action != "":
		return o.Action + "?"
	}
	return "unidentified request"
}

// NewGateway starts a gateway on a free port of the loopback interface.
func NewGateway(ctx context.Context, k *kb.KB, policy *Policy, upstream string) (*Gateway, error) {
	target, err := url.Parse(upstream)
	if err != nil {
		return nil, err
	}
	if err := Loopback(upstream); err != nil {
		return nil, err
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	g := &Gateway{kb: k, policy: policy, url: "http://" + listener.Addr().String(), done: make(chan error, 1)}
	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Host = r.In.Host
		},
		// The upstream is on this machine, whatever proxies are configured.
		Transport: &http.Transport{Proxy: nil, ResponseHeaderTimeout: 2 * time.Minute},
	}
	g.server = &http.Server{Handler: g, ReadHeaderTimeout: 30 * time.Second}
	go func() { g.done <- g.server.Serve(listener) }()
	return g, nil
}

// Loopback fails unless an address is on this machine.
func Loopback(address string) error {
	u, err := url.Parse(address)
	if err != nil {
		return err
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); (ip != nil && ip.IsLoopback()) || host == "localhost" {
		return nil
	}
	return fmt.Errorf("%q is not on this machine: local drills only talk to LocalStack on a loopback address", address)
}

// URL is the address that the recovery path must use as its endpoint.
func (g *Gateway) URL() string { return g.url }

// Calls returns what the gateway has seen so far.
func (g *Gateway) Calls() []Observed {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]Observed(nil), g.calls...)
}

// Observe is the Observer of a local drill. Everything that went through the
// gateway belongs to the drill.
func (g *Gateway) Observe(context.Context, time.Time, time.Time) ([]Observed, error) {
	return g.Calls(), nil
}

// Close stops the gateway.
func (g *Gateway) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := g.server.Shutdown(ctx)
	if served := <-g.done; !errors.Is(served, http.ErrServerClosed) {
		err = errors.Join(err, served)
	}
	return err
}

func (g *Gateway) record(o Observed) {
	o.Time = time.Now().UTC()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls = append(g.calls, o)
}

// ServeHTTP handles one request.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// A CONNECT request or an absolute address means that the client uses the
	// gateway as a proxy, so it wants to go somewhere else.
	if r.Method == http.MethodConnect || r.URL.IsAbs() {
		host := r.URL.Hostname()
		if r.Method == http.MethodConnect {
			host = r.Host
			if name, _, err := net.SplitHostPort(r.Host); err == nil {
				host = name
			}
		}
		_, global := g.kb.GlobalEndpointFact(host)
		g.record(Observed{Host: host, GlobalEndpoint: global, Denied: true})
		http.Error(w, "ssc drill: connections out of LocalStack are refused", http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		http.Error(w, "ssc drill: the request body could not be read", http.StatusRequestEntityTooLarge)
		return
	}
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))

	o := Identify(g.kb, r, body)
	o.Denied = g.policy.Denies(o.Action, o.Region)
	g.record(o)
	if o.Denied {
		deny(w, r, &o)
		return
	}
	g.proxy.ServeHTTP(w, r)
}

var (
	scope   = regexp.MustCompile(`Credential=[^/,\s]+/\d{8}/([a-z0-9-]+)/([a-zA-Z0-9-]+)/aws4_request`)
	rpcPath = regexp.MustCompile(`^/service/[A-Za-z0-9_.]+/operation/([A-Za-z0-9]+)$`)
)

// Identify finds out which operation a request is for. The service and region
// come from the signature. The operation is a header, a form field or a part
// of the path in most protocols. In REST protocols it follows from the method
// and the path, which is decoded for S3 only. Otherwise Operation is empty and
// Action ends in a colon.
func Identify(k *kb.KB, r *http.Request, body []byte) Observed {
	m := scope.FindStringSubmatch(r.Header.Get("Authorization"))
	if m == nil {
		return Observed{}
	}
	o := Observed{Region: m[1]}
	signing := m[2]
	name := ""
	if target := r.Header.Get("X-Amz-Target"); target != "" {
		name = target[strings.LastIndex(target, ".")+1:]
	} else if m := rpcPath.FindStringSubmatch(r.URL.Path); m != nil {
		name = m[1]
	} else if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		if form, err := url.ParseQuery(string(body)); err == nil {
			name = form.Get("Action")
		}
	} else if signing == "s3" {
		name = s3Operation(r)
	}
	if name == "" {
		name = r.URL.Query().Get("Action")
	}
	// Several services can share a signing name. The operation decides.
	prefix := signing
	var first *opmap.Service
	for _, s := range k.Operations().Services {
		if s.SigningName != signing {
			continue
		}
		if first == nil {
			first = s
			if auth := k.Authorization.Services[s.ID]; auth != nil {
				prefix = auth.Prefix
			}
		}
		if op, ok := s.Operation(name); ok && name != "" {
			o.Service, o.Operation = s.ID, op.Name
			if action, ok := k.PrimaryAction(s.ID, op.Name); ok {
				o.Action = action
			} else {
				o.Action = prefix + ":" + op.Name
			}
			return o
		}
	}
	if first != nil {
		o.Service = first.ID
	}
	o.Action = prefix + ":" + name
	return o
}

// subresources maps query parameters of S3 to the operations that they mean
// with the methods PUT and DELETE.
var subresources = map[string][2]string{
	"cors":              {"PutBucketCors", "DeleteBucketCors"},
	"accelerate":        {"PutBucketAccelerateConfiguration", ""},
	"requestPayment":    {"PutBucketRequestPayment", ""},
	"object-lock":       {"PutObjectLockConfiguration", ""},
	"tagging":           {"PutBucketTagging", "DeleteBucketTagging"},
	"replication":       {"PutBucketReplication", "DeleteBucketReplication"},
	"encryption":        {"PutBucketEncryption", "DeleteBucketEncryption"},
	"lifecycle":         {"PutBucketLifecycleConfiguration", "DeleteBucketLifecycle"},
	"notification":      {"PutBucketNotificationConfiguration", ""},
	"logging":           {"PutBucketLogging", ""},
	"versioning":        {"PutBucketVersioning", ""},
	"policy":            {"PutBucketPolicy", "DeleteBucketPolicy"},
	"ownershipControls": {"PutBucketOwnershipControls", "DeleteBucketOwnershipControls"},
	"acl":               {"PutBucketAcl", ""},
	"publicAccessBlock": {"PutPublicAccessBlock", "DeletePublicAccessBlock"},
	"website":           {"PutBucketWebsite", "DeleteBucketWebsite"},
}

// s3Operation decodes the requests of S3 that a blackout denies, and the
// common ones on objects. It returns "" for anything else.
func s3Operation(r *http.Request) string {
	bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	// With virtual hosts, the path holds the key only.
	if host, _, _ := strings.Cut(r.Host, ":"); net.ParseIP(host) == nil && strings.Contains(host, ".s3.") {
		bucket, key = host, strings.TrimPrefix(r.URL.Path, "/")
	}
	if bucket == "" {
		return "ListBuckets"
	}
	query := r.URL.Query()
	if key != "" {
		if len(query) > 0 && !query.Has("x-id") && !query.Has("versionId") {
			return ""
		}
		return map[string]string{http.MethodGet: "GetObject", http.MethodPut: "PutObject", http.MethodDelete: "DeleteObject", http.MethodHead: "HeadObject"}[r.Method]
	}
	index := map[string]int{http.MethodPut: 0, http.MethodDelete: 1}
	i, changes := index[r.Method]
	if !changes {
		if r.Method == http.MethodGet && query.Has("list-type") {
			return "ListObjectsV2"
		}
		return ""
	}
	for name, operations := range subresources {
		if query.Has(name) {
			return operations[i]
		}
	}
	return []string{"CreateBucket", "DeleteBucket"}[i]
}

// deny answers like AWS does, in the protocol of the request, so that SDKs
// raise their usual access error.
func deny(w http.ResponseWriter, r *http.Request, o *Observed) {
	message := fmt.Sprintf("ssc blackout drill: %s is denied in %s", o.Action, o.Region)
	w.Header().Set("X-Amzn-Requestid", "ssc-drill")
	w.Header().Set("X-Amzn-Errortype", "AccessDeniedException")
	write := func(contentType string, body []byte) {
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(http.StatusForbidden)
		// The client may be gone already, and the call is recorded anyway.
		_, _ = w.Write(body) //nolint:gosec // The client is an AWS SDK on this machine, and XML is escaped.
	}
	contentType := r.Header.Get("Content-Type")
	switch {
	case rpcPath.MatchString(r.URL.Path):
		w.Header().Set("Smithy-Protocol", "rpc-v2-cbor")
		write("application/cbor", cborMap("__type", "AccessDeniedException", "message", message))
	case r.Header.Get("X-Amz-Target") != "" || strings.Contains(contentType, "json"):
		body, err := json.Marshal(map[string]string{"__type": "AccessDeniedException", "message": message})
		if err != nil {
			body = []byte("{}")
		}
		write("application/x-amz-json-1.1", body)
	case o.Service == "EC2":
		write("text/xml", []byte("<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>"+xmlEscape(message)+"</Message></Error></Errors><RequestID>ssc-drill</RequestID></Response>"))
	case o.Service == "S3":
		write("application/xml", []byte("<Error><Code>AccessDenied</Code><Message>"+xmlEscape(message)+"</Message></Error>"))
	default:
		write("text/xml", []byte("<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>"+xmlEscape(message)+"</Message></Error><RequestId>ssc-drill</RequestId></ErrorResponse>"))
	}
}

func xmlEscape(text string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)
}

// cborMap encodes a small map of texts in CBOR.
func cborMap(pairs ...string) []byte {
	out := []byte{0xa0 | byte(len(pairs)/2)} //nolint:gosec // Callers pass a few constants.
	for _, s := range pairs {
		if len(s) > 255 {
			s = s[:255]
		}
		out = append(out, 0x78, byte(len(s))) //nolint:gosec // The length was limited above.
		out = append(out, s...)
	}
	return out
}
