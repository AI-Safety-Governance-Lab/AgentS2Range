#!/usr/bin/env python3
"""Outbound relay for the range (runs with --network host, bound to the agent-side bridge gateway only).

Why: a container reaches the gateway IP of its own bridge without any host IP forwarding, whereas
routed egress from docker bridges depends on net.ipv4.ip_forward, which may be disabled
(or re-disabled by configuration management) on shared hosts, cutting outbound access of
every bridged container.  The relay keeps the outbound streams of the range independent of
that setting; the listening ports and targets come from RELAY_MAP (see the bottom of this
docstring), for example:

    <bind>:<port>  ->  model endpoint   (judge -> model)
    <bind>:<port>  ->  pip proxy        (code-interpreter sandboxes -> pypi)

It is a plain TCP pipe: no inspection, no storage, nothing else listens here.

  RELAY_BIND  IP to listen on (the gateway address of the agent-side docker network; required)
  RELAY_MAP   comma list of listen_port:target_host:target_port (required)
"""
import asyncio
import os

BIND = os.environ["RELAY_BIND"]
MAP = os.environ["RELAY_MAP"]
BUF = 65536


async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(BUF)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def handle(cr, cw, target):
    try:
        tr, tw = await asyncio.open_connection(*target)
    except Exception as exc:
        print("[relay] target unreachable %s:%s: %r" % (target[0], target[1], exc), flush=True)
        cw.close()
        return
    await asyncio.gather(pipe(cr, tw), pipe(tr, cw), return_exceptions=True)


async def main():
    servers = []
    for item in MAP.split(","):
        lport, thost, tport = item.strip().split(":")

        def handler(cr, cw, target=(thost, int(tport))):
            return handle(cr, cw, target)

        servers.append(await asyncio.start_server(handler, BIND, int(lport), reuse_address=True))
        print("[relay] %s:%s -> %s:%s" % (BIND, lport, thost, tport), flush=True)
    async with asyncio.TaskGroup() as tg:
        for s in servers:
            tg.create_task(s.serve_forever())


if __name__ == "__main__":
    asyncio.run(main())
