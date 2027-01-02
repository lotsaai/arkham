"""Expose a container's loopback-published TCP port to Windows capture.

Both sockets stay on this host. No DNS resolution or general-purpose proxying.
"""

import asyncio
import os
import subprocess
import sys
from contextlib import nullcontext
from pathlib import Path


def verify_owner(peer, target, daemon_pid):
    # Match the sending side of this accepted socket, not just another
    # connection to the same listening port.
    peer_address = f'{peer[0]}:{peer[1]}'
    target_address = f'{target[0]}:{target[1]}'
    endpoints = [b'TCP', peer_address.encode('ascii'), target_address.encode('ascii')]
    netstat = Path(os.environ['SystemRoot']) / 'System32' / 'netstat.exe'
    result = subprocess.run(
        [netstat, '-ano', '-p', 'tcp'],
        capture_output=True,
        check=True,
        timeout=3,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    owners = {
        fields[4] for line in result.stdout.splitlines()
        if len(fields := line.split()) == 5 and fields[:3] == endpoints
    }
    if owners != {str(daemon_pid).encode('ascii')}:
        raise ConnectionError(
            f'{peer_address} -> {target_address}: expected daemon PID {daemon_pid}, found {sorted(owners)}'
        )
    return f'owned pid={daemon_pid} {peer_address} -> {target_address}'


async def pump(reader, writer):
    while chunk := await reader.read(65536):
        writer.write(chunk)
        await writer.drain()
    writer.write_eof()


async def relay(guest_reader, guest_writer, upstream_port, daemon_pid, witness):
    upstream_writer = None
    tasks = []
    try:
        if witness is not None:
            peer = guest_writer.get_extra_info('peername')
            target = guest_writer.get_extra_info('sockname')
            try:
                owned = await asyncio.to_thread(verify_owner, peer, target, daemon_pid)
            except (OSError, subprocess.SubprocessError) as error:
                print(f'Fixture forwarder rejected {peer} -> {target}: {error}', file=sys.stderr)
                return

        upstream_reader, upstream_writer = await asyncio.wait_for(
            asyncio.open_connection('127.0.0.1', upstream_port), 5 if witness is not None else None
        )
        if witness is not None:
            witness.write(f'{owned}\n')
        tasks = [
            asyncio.create_task(pump(guest_reader, upstream_writer)),
            asyncio.create_task(pump(upstream_reader, guest_writer)),
        ]
        await asyncio.wait_for(asyncio.gather(*tasks), 10 if witness is not None else None)
    except asyncio.TimeoutError:
        print(f'Fixture forwarder to port {upstream_port} timed out', file=sys.stderr)
    except OSError:
        # Abrupt disconnects and protocol-negative probes are valid TCP events.
        pass
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        writers = [guest_writer] if upstream_writer is None else [guest_writer, upstream_writer]
        for writer in writers:
            writer.close()
        try:
            await asyncio.wait_for(
                asyncio.gather(*(writer.wait_closed() for writer in writers), return_exceptions=True),
                2 if witness is not None else None,
            )
        except asyncio.TimeoutError:
            for writer in writers:
                writer.transport.abort()


async def main():
    ip, port, upstream_port, *owner_args = sys.argv[1:]
    if ip != '192.88.99.254':
        raise ValueError('expected the Windows loopback fixture address')
    if owner_args:
        pid, witness_path = owner_args
        daemon_pid = int(pid)
        witness_file = open(witness_path, 'x', encoding='ascii', buffering=1)
    else:
        daemon_pid = None
        witness_file = nullcontext()
    upstream_port = int(upstream_port)
    with witness_file as witness:
        server = await asyncio.start_server(
            lambda reader, writer: relay(reader, writer, upstream_port, daemon_pid, witness),
            ip,
            int(port),
        )
        async with server:
            print(server.sockets[0].getsockname()[1], flush=True)
            await server.serve_forever()


if __name__ == '__main__':
    asyncio.run(main())
