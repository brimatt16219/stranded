# Roadmap

What may come after version 0.1. None of it is promised.

## Other clouds

Google Cloud and Azure have the same problem in other places. The graph, the rules and the reports do not depend on AWS. The knowledge base and the analyzers do, and each cloud needs its own cited facts.

## Kubernetes and Helm

Recovery can need the API of a cluster, or an image registry that exists in one region only. Analyzers for manifests and charts would find that.

## Dependencies outside the cloud

Identity providers, CI services and package registries can be down as well. A recovery path that needs one of them depends on it just as much as on a control plane.

## Shared evidence

A public data set of drill results, without names, would show which dependencies are the most common.

If one of these matters to you, say so in an [issue](https://github.com/brimatt16219/stranded/issues).
