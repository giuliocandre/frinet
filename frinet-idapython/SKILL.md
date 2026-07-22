# Frinet IDAPython API

Import the loaded Frinet plugin from an IDAPython console:

```python
import __plugins__Frinet as frinet
```

All APIs require an indexed Frinet trace database to be open. They raise
`RuntimeError` otherwise. Runtime addresses are trace addresses; convert a
static IDA code address with `frinet.frinet_ctx.db.slide(ida_ea)` before using
it as a program counter.

## Trace state

```python
time = frinet.get_current_trace_time()
frinet.set_current_trace_time(time)
registers = frinet.get_current_registers()
```

`get_current_registers()` returns a dictionary from register name to integer
value. An unavailable register has the value `None`. Setting time synchronizes
the timeline, register and memory views, and moves IDA to the matching PC when
the trace can be mapped back to an IDA address.

## Execution navigation

```python
frinet.goto_next_execution(runtime_pc)
frinet.goto_prev_execution(runtime_pc)
times = frinet.find_all_executions(runtime_pc)
```

These select the next or previous trace time with the requested runtime PC.
They are no-ops when no matching execution exists in the requested direction.
`find_all_executions()` returns every matching trace time in chronological
order without changing the selected trace time.

## Memory reads

```python
values = frinet.memory_read_bytes(runtime_addr, size)
qword = frinet.memory_read_qword(runtime_addr)
```

`memory_read_bytes()` returns one entry per requested byte at the selected
trace time. Each entry is an integer from 0 through 255, or `None` when the
byte is unavailable in reconstructed trace memory. The size must not be
negative. `memory_read_qword()` reconstructs eight bytes as a little-endian
unsigned integer; it returns `None` when any byte is unavailable.

## Memory-access navigation

```python
addr_range = (addr_min, addr_max)
frinet.goto_next_memory_access(addr_range, "access")
frinet.goto_prev_memory_access(addr_range, "read")
times = frinet.find_all_memory_accesses(addr_range, "write")
```

Ranges are inclusive and match memory events that overlap any byte in the
range. The access type is `"read"`, `"write"`, or `"access"` for the union of
reads and writes. The `goto_*` APIs update the selected trace time and IDA
view; `find_all_memory_accesses()` returns sorted, unique trace times without
changing the selection.

The same context is exposed as `frinet.frinet_ctx` for advanced use.
