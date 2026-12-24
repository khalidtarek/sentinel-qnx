"""Shared UDP sender for the simulators.

Frame sources are plain generators yielding (delay_ms, frame_bytes), so tests can
feed them to rules_ref.Engine with a virtual clock and no sockets.
"""
import socket
import sys
import time


def open_socket(src):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if src:
        try:
            s.bind((src, 0))
        except OSError as e:
            sys.exit(f"cannot bind source address {src}: {e}\n"
                     f"  Linux: sudo ip addr add {src}/24 dev <eth>   (127.x.y.z works on loopback as is)\n"
                     f"  Windows (admin): netsh interface ipv4 add address \"Ethernet\" {src} 255.255.255.0")
    return s


def run(frames, src, dst, verbose=False):
    """Send every frame from the generator, honouring its delays. Returns frames sent."""
    s = open_socket(src)
    n = 0
    t_next = time.monotonic()
    try:
        for delay_ms, frame in frames:
            t_next += delay_ms / 1000.0
            pause = t_next - time.monotonic()
            if pause > 0:
                time.sleep(pause)
            elif pause < -delay_ms / 1000.0:
                # Behind schedule (host stall): send now and re-anchor, like a real ECU's periodic
                # task. Catching up would emit a burst the IDS rightly flags as TIMING.
                t_next = time.monotonic()
            s.sendto(frame, dst)
            n += 1
            if verbose:
                print(frame.hex(), flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        s.close()
    return n


def virtual_feed(engine, src_ip, frames, start_ms=0):
    """Feed generator output to a rules_ref.Engine on a virtual clock; returns list of results."""
    now, out = start_ms, []
    for delay_ms, frame in frames:
        now += delay_ms
        out.append(engine.evaluate(src_ip, frame, now))
    return out
