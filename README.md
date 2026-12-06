All `tc/ingress` and `tc/egress` paths must return `TC_ACT_UNSPEC` (never `TC_ACT_OK`) so packets cascade to downstream `aw-bpf` accounting/QoS filters at `pref 2`.
