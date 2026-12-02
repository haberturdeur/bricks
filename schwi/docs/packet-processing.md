# Packet processing and congestion

A device may receive packets faster than it can process them. Schwi models this
with a per-device FIFO in [`core.hpp`](../include/bricks/schwi/core.hpp), configured
by `Config::packet_processing` or `set_packet_processing_config`.

`arrival_to_start_delay` sets the earliest processing start after arrival.
`service_time` keeps the worker occupied after its handler starts. Backlog starts
at the later of arrival-plus-delay and the preceding completion, so waiting time
can overlap the minimum arrival delay. Other events continue during service;
only that device's subsequent packet starts wait. Capacity counts active plus
queued work; excess arrivals are dropped at the tail. Zero capacity rejects
every packet; an unset capacity is unbounded. Reconfiguration is rejected while
work is outstanding. Handlers run at processing start; a throwing handler consumes
its packet and aborts that run while its configured service interval remains.

Logs distinguish arrival, processing start, completion and queue overflow.
Radio reachability/reception loss remains a separate drop. Delayed work has trace
items; zero-delay inline work stays inside its arrival trace item. Both radio
backends use this processing path.

Commit `eee5b1e` added processing queues and congestion. Separating radio delivery
from device service lets tests identify whether loss comes from connectivity or
application overload, without globally blocking simulated time. Further owner
rationale is not recorded.

[`packet_processing_tests.cpp`](../tests/src/packet_processing_tests.cpp) checks
the lifecycle and queue model. [`packet_congestion.cpp`](../examples/packet_congestion.cpp)
exports a congestion scenario for inspection. Both use the Schwi CMake build.
