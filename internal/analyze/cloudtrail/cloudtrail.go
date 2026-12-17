// Package cloudtrail reads CloudTrail logs and compares the calls in them with
// the calls that static analysis found.
package cloudtrail

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// Limits on log files, which are usually below one megabyte.
const (
	maxLog   = 1 << 30
	maxFiles = 100000
)

// Event is the part of a CloudTrail event that ssc uses. It leaves out request
// parameters, which can contain sensitive values.
type Event struct {
	ID     string    `json:"id"`
	Time   time.Time `json:"time"`
	Source string    `json:"source"`
	Name   string    `json:"name"`
	Region string    `json:"region"`
	// ErrorCode is empty if the call succeeded.
	ErrorCode string `json:"errorCode,omitempty"`
	// Role is the ARN of the role, or of its session if the event does not
	// name the role.
	Role string `json:"role"`
	// Via is the AWS service that made the call on behalf of the role.
	Via string `json:"via,omitempty"`
	// Host is the host name that the client used.
	Host string `json:"host,omitempty"`
}

// Denied reports whether the call was refused for lack of permission.
func (e *Event) Denied() bool {
	switch e.ErrorCode {
	case "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Client.UnauthorizedOperation", "NotAuthorized", "AuthorizationError":
		return true
	}
	return false
}

// Filter selects events.
type Filter struct {
	Role         string
	Since, Until time.Time
}

// Match reports whether an event is selected.
func (f *Filter) Match(e *Event) bool {
	if !f.Since.IsZero() && e.Time.Before(f.Since) || !f.Until.IsZero() && e.Time.After(f.Until) {
		return false
	}
	return f.Role == "" || sameRole(f.Role, e.Role)
}

// sameRole compares a role ARN with the ARN in an event, which can be that of
// a session: arn:aws:sts::123456789012:assumed-role/name/session.
func sameRole(role, seen string) bool {
	if role == seen {
		return true
	}
	r, s := strings.SplitN(role, ":", 6), strings.SplitN(seen, ":", 6)
	if len(r) != 6 || len(s) != 6 || r[4] != s[4] {
		return false
	}
	session := strings.Split(s[5], "/")
	return len(session) >= 2 && session[0] == "assumed-role" && session[1] == r[5][strings.LastIndex(r[5], "/")+1:]
}

// record is an event as CloudTrail writes it.
type record struct {
	EventID       string    `json:"eventID"`
	EventTime     time.Time `json:"eventTime"`
	EventSource   string    `json:"eventSource"`
	EventName     string    `json:"eventName"`
	EventType     string    `json:"eventType"`
	AWSRegion     string    `json:"awsRegion"`
	ErrorCode     string    `json:"errorCode"`
	SourceAddress string    `json:"sourceIPAddress"`
	TLS           struct {
		Host string `json:"clientProvidedHostHeader"`
	} `json:"tlsDetails"`
	Identity struct {
		ARN            string `json:"arn"`
		InvokedBy      string `json:"invokedBy"`
		SessionContext struct {
			Issuer struct {
				ARN string `json:"arn"`
			} `json:"sessionIssuer"`
		} `json:"sessionContext"`
	} `json:"userIdentity"`
}

func (r *record) event() (Event, bool) {
	// Events that AWS creates by itself are not calls.
	if r.EventSource == "" || r.EventName == "" || r.EventType == "AwsServiceEvent" {
		return Event{}, false
	}
	e := Event{
		ID: r.EventID, Time: r.EventTime, Source: r.EventSource, Name: r.EventName, Region: r.AWSRegion,
		ErrorCode: r.ErrorCode, Role: r.Identity.SessionContext.Issuer.ARN, Via: r.Identity.InvokedBy, Host: r.TLS.Host,
	}
	if e.Role == "" {
		e.Role = r.Identity.ARN
	}
	if e.Via == "" && strings.HasSuffix(r.SourceAddress, ".amazonaws.com") {
		e.Via = r.SourceAddress
	}
	return e, true
}

// ErrNotAPICall marks events that are no API calls, such as sign-ins.
var ErrNotAPICall = errors.New("not an API call")

// ParseEvent reads a single event, as LookupEvents returns it.
func ParseEvent(data []byte) (Event, error) {
	var r record
	if err := json.Unmarshal(data, &r); err != nil {
		return Event{}, err
	}
	e, ok := r.event()
	if !ok {
		return Event{}, ErrNotAPICall
	}
	return e, nil
}

// Read reads one log file, {"Records": [...]}, and returns the events that
// match. It decodes one event at a time, because files can be large.
func Read(r io.Reader, f Filter) ([]Event, error) {
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("not a CloudTrail log: it is not a JSON object")
	}
	var out []Event
	found := false
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if key != "Records" {
			var skipped json.RawMessage
			if err := dec.Decode(&skipped); err != nil {
				return nil, err
			}
			continue
		}
		found = true
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			return nil, errors.New("not a CloudTrail log: Records is not a list")
		}
		for dec.More() {
			var r record
			if err := dec.Decode(&r); err != nil {
				return nil, fmt.Errorf("event %d: %w", len(out)+1, err)
			}
			if e, ok := r.event(); ok && f.Match(&e) {
				out = append(out, e)
			}
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
	}
	if !found {
		return nil, errors.New("not a CloudTrail log: it has no Records")
	}
	return out, nil
}

// readFile reads a log that may be compressed.
func readFile(r io.Reader, f Filter) ([]Event, error) {
	b := bufio.NewReader(r)
	var in io.Reader = b
	if magic, err := b.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		z, err := gzip.NewReader(b)
		if err != nil {
			return nil, err
		}
		in = z
	}
	limited := &io.LimitedReader{R: in, N: maxLog}
	events, err := Read(limited, f)
	if limited.N <= 0 {
		return nil, fmt.Errorf("larger than %d bytes after decompression", maxLog)
	}
	return events, err
}

func isLog(name string) bool {
	return strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".json.gz")
}

// digest files describe logs and contain no events.
func isDigest(name string) bool { return strings.Contains(name, "CloudTrail-Digest") }

// LoadLocal reads a log file, or every log under a directory.
func LoadLocal(path string, f Filter) (events []Event, err error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	dir, pattern := path, ""
	if !info.IsDir() {
		dir, pattern = filepath.Split(path)
		if dir == "" {
			dir = "."
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	read := func(name string) (err error) {
		file, err := root.Open(filepath.FromSlash(name))
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, file.Close()) }()
		found, err := readFile(file, f)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		events = append(events, found...)
		return nil
	}
	if pattern != "" {
		return events, read(pattern)
	}
	count := 0
	err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() || !isLog(name) || isDigest(name) {
			return err
		}
		if count++; count > maxFiles {
			return fmt.Errorf("more than %d log files: choose a smaller directory", maxFiles)
		}
		return read(name)
	})
	if err == nil && count == 0 {
		err = fmt.Errorf("%s has no .json or .json.gz files", path)
	}
	return events, err
}

// S3 is the part of the S3 client that LoadS3 needs. It can only read.
type S3 interface {
	ListObjectsV2(ctx context.Context, in *s3.ListObjectsV2Input, opts ...func(*s3.Options)) (*s3.ListObjectsV2Output, error)
	GetObject(ctx context.Context, in *s3.GetObjectInput, opts ...func(*s3.Options)) (*s3.GetObjectOutput, error)
}

// LoadS3 reads every log under an address such as s3://bucket/prefix.
func LoadS3(ctx context.Context, client S3, address string, f Filter) ([]Event, error) {
	bucket, prefix, _ := strings.Cut(strings.TrimPrefix(address, "s3://"), "/")
	if bucket == "" {
		return nil, fmt.Errorf("%q names no bucket", address)
	}
	var events []Event
	count := 0
	pages := s3.NewListObjectsV2Paginator(client, &s3.ListObjectsV2Input{Bucket: &bucket, Prefix: &prefix})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, o := range page.Contents {
			key := aws.ToString(o.Key)
			if !isLog(key) || isDigest(key) || (!f.Since.IsZero() && o.LastModified != nil && o.LastModified.Before(f.Since)) {
				continue
			}
			if count++; count > maxFiles {
				return nil, fmt.Errorf("more than %d log files: use a longer prefix", maxFiles)
			}
			found, err := object(ctx, client, bucket, key, f)
			if err != nil {
				return nil, fmt.Errorf("s3://%s/%s: %w", bucket, key, err)
			}
			events = append(events, found...)
		}
	}
	if count == 0 {
		return nil, fmt.Errorf("%s has no .json or .json.gz objects in the time window", address)
	}
	return events, nil
}

func object(ctx context.Context, client S3, bucket, key string, f Filter) (events []Event, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, out.Body.Close()) }()
	return readFile(out.Body, f)
}
