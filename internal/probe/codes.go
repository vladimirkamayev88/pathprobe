package probe

// The code registry. IDs are grouped by layer:
//
//	PP-0xxx  probe-level (the tool itself, never a path verdict)
//	PP-1xxx  TCP reachability
//	PP-2xxx  TLS handshake and SNI treatment
//	PP-3xxx  path MTU
//	PP-4xxx  throughput, shaping and policing
//	PP-5xxx  stability over time
//	PP-6xxx  baseline comparison
//
// IDs are permanent. A code may be deprecated but never reused with a
// different meaning, because alerts and runbooks are written against them.
var (
	CodeProbeError = register("PP-0001", SevError,
		"Probe error",
		"The check could not be executed -- bad configuration, unreachable agent, or a local resource limit. This says nothing about the health of the path.")
	CodeProbeSkipped = register("PP-0002", SevOK,
		"Check skipped",
		"The check does not apply to this run, for example an MTU measurement requested over a SOCKS5 route where packet sizes are not observable.")

	CodeTCPOK = register("PP-1001", SevOK,
		"TCP reachable",
		"Every connect attempt completed within the sampling window.")
	CodeTCPFlaky = register("PP-1002", SevDegraded,
		"TCP intermittent",
		"Connects succeed but a minority fail or take far longer than the median, which is how a path looks while it is going bad rather than after.")
	CodeTCPRefused = register("PP-1101", SevBlocked,
		"TCP refused",
		"The peer answered the SYN with a RST. Something is reachable at that address and is declining the port -- a closed port or a local firewall REJECT, not a silent middlebox.")
	CodeTCPTimeout = register("PP-1102", SevBlocked,
		"TCP timeout",
		"SYNs went unanswered. The packets are being dropped somewhere on the path or the host is down; a refused connection would have looked different.")
	CodeTCPUnreachable = register("PP-1103", SevBlocked,
		"TCP unreachable",
		"The local stack rejected the attempt with a routing error before any packet could be usefully sent.")

	CodeTLSOK = register("PP-2001", SevOK,
		"TLS handshake completed",
		"The ClientHello crossed the path and the server completed a handshake.")
	CodeTLSServerAlert = register("PP-2002", SevOK,
		"TLS rejected by peer",
		"The server answered with a TLS alert. The handshake failed but the path is clean: the ClientHello arrived and the reply came back.")
	CodeTLSReset = register("PP-2101", SevBlocked,
		"TLS reset after ClientHello",
		"TCP established, then the connection was reset once the ClientHello was sent. A server that dislikes a handshake sends an alert; a reset at exactly this point is the signature of something on the path reading the handshake.")
	CodeTLSTimeout = register("PP-2102", SevBlocked,
		"TLS stalled after ClientHello",
		"TCP established, the ClientHello was sent, and nothing came back. Distinct from a reset: the flow is being dropped rather than torn down.")
	CodeTLSSelective = register("PP-2103", SevImpaired,
		"TLS outcome depends on SNI",
		"Identical handshakes to the same address succeed or fail according to the server name inside them, which places the decision at a device that reads the ClientHello.")

	CodeTLSStateful = register("PP-2104", SevImpaired,
		"Blocking persists after a trigger",
		"A server name that worked at the start of the run stops working after other names have been tried. Something on the path is holding state about this flow or address rather than deciding packet by packet, so a connection that is 'working again' may simply be outside the hold-down window.")

	CodeMTUOK = register("PP-3001", SevOK,
		"Path MTU as expected",
		"Full-size packets cross the path intact in both directions.")
	CodeMTUClamped = register("PP-3002", SevOK,
		"Path MTU below link MTU, discovery working",
		"The path carries less than the local link MTU, and ICMP told the kernel so. Normal for tunnels; traffic adapts on its own.")
	CodeMTUBlackhole = register("PP-3101", SevImpaired,
		"Path MTU blackhole",
		"Large packets are discarded without any ICMP reply, so the kernel keeps believing the full link MTU and keeps sending packets that vanish. Small flows work, large ones stall forever: the classic 'connects then hangs' failure.")
	CodeMTUAsymmetric = register("PP-3102", SevImpaired,
		"Path MTU differs by direction",
		"One direction accepts larger packets than the other. Diagnosis and any MSS clamp must follow the smaller of the two.")

	CodeThroughputOK = register("PP-4001", SevOK,
		"Throughput nominal",
		"Sustained rate is within the expected band and shows no policing signature.")
	CodeThroughputPoliced = register("PP-4101", SevDegraded,
		"Traffic policed",
		"Rate settles well below the peak the same path just demonstrated, and settles unevenly. An unsteady rate under a cap means the excess is being dropped rather than queued, so the application sees retransmissions instead of delay and small flows look perfectly healthy.")
	CodeThroughputShaped = register("PP-4102", SevDegraded,
		"Traffic shaped",
		"Rate settles well below the peak the same path just demonstrated, and settles very steadily. Congestion is noisy; a rate this smooth is being metered. Often preceded by a burst allowance that runs at full speed before the cap engages.")
	CodeThroughputAsymmetric = register("PP-4103", SevDegraded,
		"Throughput asymmetric",
		"Upload and download differ by more than the link should explain, which points at per-direction treatment rather than a congested link.")
	CodeThroughputCollapsed = register("PP-4104", SevImpaired,
		"Throughput collapsed",
		"The transfer barely moves. The flow is established but carries almost nothing, which is what a transport looks like after it is classified and throttled rather than blocked.")

	CodeStabilityOK = register("PP-5001", SevOK,
		"Stable",
		"Loss and latency stayed within their sampling bands for the whole window.")
	CodeStabilityLoss = register("PP-5101", SevDegraded,
		"Loss",
		"A minority of probes failed outright over the window.")
	CodeStabilityJitter = register("PP-5102", SevDegraded,
		"Latency unstable",
		"Round-trip time varies far more than its median, or drifts upward across the window. Rising p95 against a flat p50 is queueing appearing on a path that is still nominally up.")
	CodeStabilityOutage = register("PP-5103", SevImpaired,
		"Intermittent outage",
		"Probes failed in consecutive runs, meaning the path went away and came back within the window.")

	CodeBaselineOK = register("PP-6001", SevOK,
		"Within baseline",
		"Every compared metric is inside its tolerance against the recorded baseline.")
	CodeBaselineDrift = register("PP-6101", SevDegraded,
		"Drift from baseline",
		"One or more metrics moved beyond tolerance against the recorded baseline. This is the check that turns absolute numbers into a statement about a specific path getting worse.")
)
