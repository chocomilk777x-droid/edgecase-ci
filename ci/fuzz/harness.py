#!/usr/bin/env python3
"""CI harness — boots build/disk.img in QEMU (KVM when available) and hammers it.

Modes:
  chaos  : mutated ClientHello records, raw garbage, valid TLS + hostile HTTP (rawfuzz port)
  bounds : systematic boundary cases around the CH/record/extension length checks
  http   : valid handshake, then hostile HTTP requests

Signals used for "crash":
  * QEMU process exits (the image is built -no-reboot: any triple fault/CPU reset ends it)
  * QEMU log gains a reset/exception line
  * server stops answering the readiness probe for --dead-after seconds while QEMU lives

On crash, the exact bytes last sent by every worker are dumped to artifacts/last_<tid>.bin
and the log is preserved. Deterministic per --seed so a crash is reproducible.
"""
import argparse, os, random, socket, ssl, struct, subprocess, sys, threading, time, hashlib, shutil, json

LOG = threading.Lock()
stop_at = 0.0
crashed = threading.Event()
crash_reason = [""]
sent_total = [0]

CRASH_PAT = ("check_exception", "CPU Reset", "Triple fault", "KVM: entry failed",
             "kvm_run returned", "qemu: fatal", "Guest has not initialized")


def log(*a):
    with LOG:
        print(*a, flush=True)


def read_meta(build):
    name = open(os.path.join(build, "name")).read().strip()
    guest = open(os.path.join(build, "ip")).read().strip()
    return name, guest


def parse_net(guest, port, hport):
    base = ".".join(guest.split(".")[:3])
    return (f"user,net={base}.0/24,host={base}.2,"
            f"hostfwd=tcp:127.0.0.1:{port}-{guest}:443,"
            f"hostfwd=tcp:127.0.0.1:{hport}-{guest}:80,id=n0")


def accel_args():
    if os.access("/dev/kvm", os.W_OK):
        return ["-accel", "kvm", "-cpu", "host"], "kvm"
    return ["-accel", "tcg,thread=multi", "-cpu", "max"], "tcg"


def start_qemu(build, port, hport, qlog_path):
    name, guest = read_meta(build)
    accel, kind = accel_args()
    net = parse_net(guest, port, hport)
    cmd = ["qemu-system-x86_64", "-nodefaults", "-display", "none", "-no-reboot",
           "-machine", "q35", "-smp", "2", *accel, "-m", "256",
           "-drive", f"file={build}/disk.img,format=raw,if=none,id=d0,snapshot=on",
           "-netdev", net,
           "-device", "pcie-root-port,id=rp1,chassis=1",
           "-device", "virtio-net-pci,bus=rp1,netdev=n0,disable-legacy=on,romfile=",
           "-device", "pcie-root-port,id=rp2,chassis=2",
           "-device", "virtio-scsi-pci,bus=rp2", "-device", "scsi-hd,drive=d0"]
    qlog = open(qlog_path, "ab", buffering=0)
    p = subprocess.Popen(cmd, stdout=qlog, stderr=qlog, stdin=subprocess.DEVNULL)
    return p, name, guest, kind, qlog_path


def tls_ok(port, name, timeout=3.0):
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=timeout),
                            server_hostname=name)
        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        d = s.recv(64)
        s.close()
        return b"HTTP" in d or b"200" in d
    except Exception:
        return False


def wait_ready(port, name, qemu, qlog_path, tries=120):
    for _ in range(tries):
        if qemu.poll() is not None:
            return False
        if tls_ok(port, name, timeout=2):
            return True
        time.sleep(0.5)
    return False


# ---------------- traffic generation ----------------

def ch_skeleton(rnd, sid_len=32, key_share=True, sni=None):
    body = b"\x03\x03" + rnd.randbytes(32) + bytes([sid_len]) + rnd.randbytes(sid_len)
    body += b"\x00\x02\x13\x01" + b"\x01\x00"
    exts = b"\x00\x2b\x00\x03\x02\x03\x04"
    exts += b"\x00\x0a\x00\x02\x00\x1d"
    exts += b"\x00\x0d\x00\x04\x00\x02\x04\x03"
    if key_share:
        exts += b"\x00\x33\x00\x24\x00\x1d\x00\x20" + rnd.randbytes(32)
    if sni:
        h = sni.encode()
        ent = b"\x00" + struct.pack(">H", len(h)) + h
        exts += b"\x00\x00" + struct.pack(">H", len(ent) + 2) + struct.pack(">H", len(ent)) + ent
    body += struct.pack(">H", len(exts)) + exts
    return b"\x01" + len(body).to_bytes(3, "big") + body


def rec(hs, rtype=0x16, ver=b"\x03\x01"):
    return bytes([rtype]) + ver + struct.pack(">H", len(hs)) + hs


def mutate(rnd, b):
    b = bytearray(b)
    for _ in range(rnd.randint(1, 8)):
        k = rnd.random()
        if k < 0.40 and b:
            b[rnd.randrange(len(b))] = rnd.randrange(256)
        elif k < 0.55 and len(b) > 8:
            i = rnd.randrange(len(b) - 4)
            b[i:i + 2] = rnd.choice([b"\xff\xff", b"\x00\x00", b"\x7f\xff", rnd.randbytes(2)])
        elif k < 0.70:
            i = rnd.randrange(len(b) + 1)
            b[i:i] = rnd.randbytes(rnd.randint(1, 40))
        elif k < 0.85 and len(b) > 10:
            i = rnd.randrange(len(b) - 5)
            del b[i:i + rnd.randint(1, 6)]
        else:
            i = rnd.randrange(len(b) + 1)
            b[i:i] = rnd.randbytes(rnd.randint(1, 1200))
    return bytes(b)


HTTP_REQS = [
    b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
    b"HEAD / HTTP/1.1\r\n\r\n",
    b"GET /" + b"A" * 3000 + b" HTTP/1.1\r\n\r\n",
    b"GET / HTTP/1.1\r\nAccept-Encoding: " + b"br," * 900 + b"\r\n\r\n",
    b"GET / HTTP/1.1\r\nIf-None-Match: \"" + b"x" * 3000 + b"\"\r\n\r\n",
    b"GET / HTTP/1.1\r\nIf-None-Match: *\r\n\r\n",
    b"GET / HTTP/1.1\r\nRange: bytes=0-" + b"9" * 100 + b"\r\n\r\n",
    b"GET /" + b"\xff" * 200 + b" HTTP/1.1\r\n\r\n",
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
    b"\x17\x03\x03\x00\x05hello",
    b"GET / HTTP/1.1\r\nHost: " + b"h" * 2000 + b"\r\n\r\n",
]


def ch_of_record_len(rnd, name, target, overclaim=False):
    """Build one ClientHello whose *record body* is about `target` bytes.
    Padding goes in a private-use extension (0xfe00). If overclaim, the extension's inner
    length promises more bytes than the record actually carries."""
    base = ch_skeleton(rnd, sni=name)
    need = target - len(base)
    if need < 4:
        return base
    inner = need - 4
    if overclaim:
        claimed = min(0xFFFF, inner + rnd.choice([1, 2, 64, 1024, 4096]))
        ext = b"\xfe\x00" + struct.pack(">H", claimed) + b"\x00" * inner
    else:
        ext = b"\xfe\x00" + struct.pack(">H", inner) + b"\x00" * inner
    # rebuild: body = version..compression + ext_len + exts ; append ext
    body = bytearray(base[4:])
    # original extensions block sits at the end; grow its 2-byte total
    total_off = len(body) - 2 - ext_block_len(bytes(body))
    body[total_off:total_off + 2] = struct.pack(">H", ext_block_len(bytes(body)) + len(ext))
    body += ext
    return b"\x01" + len(body).to_bytes(3, "big") + bytes(body)


def ext_block_len(ch_body):
    """Length of the extensions block in a handshake *body* (type byte removed)."""
    p = 2 + 32
    sid = ch_body[p]
    p += 1 + sid
    clen = struct.unpack(">H", ch_body[p:p + 2])[0]
    p += 2 + clen
    comp = ch_body[p]
    p += 1 + comp
    return struct.unpack(">H", ch_body[p:p + 2])[0]

def bounds_cases(rnd, name):
    """Systematic length-boundary cases. Each is a list of byte chunks to send."""
    cases = []
    # 1. record body sizes straddling CHMAX=4080 and 16-bit boundaries
    for target in (1000, 4000, 4060, 4070, 4075, 4079, 4080, 4081, 4085, 4100, 4200, 8191, 16384, 65534):
        for over in (False, True):
            hs = ch_of_record_len(rnd, name, target, overclaim=over)
            cases.append((f"ch_len_{target}{'_oc' if over else ''}", [rec(hs)]))
    # 2. handshake length field lies
    for claimed in (0, 1, 5, 4000, 0x7FFFFF, 0xFFFFFF):
        hs = ch_skeleton(rnd, sid_len=32)
        hs = b"\x01" + struct.pack(">I", claimed)[1:] + hs[4:]
        cases.append((f"hs_claim_{claimed:x}", [rec(hs)]))
    # 3. record length field lies
    r0 = bytearray(rec(ch_skeleton(rnd)))
    for claimed in (0, 1, 5, 4079, 4080, 4081, 0xFFFF):
        r = bytearray(r0)
        r[3:5] = struct.pack(">H", claimed)
        cases.append((f"rec_claim_{claimed:x}", [bytes(r)]))
    # 4. fragmentation: one CH across k records; headers cut mid-field
    full = rec(ch_skeleton(rnd, sni=name))
    for k in (2, 3, 5, 17, 64):
        step = max(1, len(full) // k)
        cases.append((f"frag_{k}", [full[i:i + step] for i in range(0, len(full), step)]))
    for cut in (1, 2, 3, 4, 5):
        cases.append((f"hdr_cut_{cut}", [full[:cut], full[cut:]]))
    # 5. extension-block 16-bit field sweep near the CH tail
    hs0 = bytearray(ch_skeleton(rnd, sni=name))
    lo = max(0, len(hs0) - 0x60)
    for off in range(lo, len(hs0) - 1, 2):
        for val in (0, 1, 0xFFFF):
            h = bytearray(hs0)
            h[off:off + 2] = struct.pack(">H", val)
            cases.append((f"ext_sweep_{off}_{val:x}", [rec(bytes(h))]))
    # 6. session id wedges
    for sid_len in (0, 1, 31, 32, 33, 64, 255):
        cases.append((f"sid_{sid_len}", [rec(ch_skeleton(rnd, sid_len=sid_len))]))
    # 7. record types / interleaving
    for rt in (0x14, 0x15, 0x17, 0x18, 0x00, 0xB0, 0xFF):
        cases.append((f"rtype_{rt:02x}", [rec(ch_skeleton(rnd), rtype=rt)]))
    cases.append(("ccs_then_ch", [rec(b"\x01", rtype=0x14), rec(ch_skeleton(rnd))]))
    cases.append(("hrr_like", [rec(b"\x02\x00\x00\x00\x03\x03" + rnd.randbytes(32) +
                                     b"\x00\x13\x01\x00\x00\x00")]))
    cases.append(("empty_record", [b""]))
    return cases


def one_chaos(rnd, port, name, tid, art):
    hs = ch_skeleton(rnd, sni=name if rnd.random() < 0.5 else None)
    try:
        if rnd.random() < 0.62:
            data = mutate(rnd, rec(hs)) if rnd.random() < 0.82 else rnd.randbytes(rnd.randint(1, 3000))
            s = socket.create_connection(("127.0.0.1", port), timeout=2)
            dump_last(art, tid, data)
            s.sendall(data)
            s.settimeout(0.35)
            try:
                s.recv(4096)
            except Exception:
                pass
            for _ in range(rnd.randint(0, 3)):
                g = rnd.randbytes(rnd.randint(1, 600))
                try:
                    dump_last(art, tid, g)
                    s.sendall(g)
                except Exception:
                    break
            s.close()
        else:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            raw = socket.create_connection(("127.0.0.1", port), timeout=2)
            c = ctx.wrap_socket(raw, server_hostname=name)
            req = rnd.choice(HTTP_REQS)
            dump_last(art, tid, req)
            c.sendall(req)
            c.settimeout(0.4)
            try:
                c.recv(4096)
            except Exception:
                pass
            c.close()
    except Exception:
        pass


def dump_last(art, tid, data):
    try:
        with open(os.path.join(art, f"last_{tid}.bin"), "wb") as f:
            f.write(data)
    except Exception:
        pass


def one_bounds(rnd, port, name, tid, art, cases, idx_box):
    with LOG:
        if idx_box[0] >= len(cases):
            return None
        label, chunks = cases[idx_box[0]]
        idx_box[0] += 1
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=2)
        for ch in chunks:
            dump_last(art, tid, ch)
            s.sendall(ch)
        s.settimeout(0.4)
        try:
            s.recv(4096)
        except Exception:
            pass
        s.close()
    except Exception:
        pass
    log(f"  case {label}")
    return True


def worker(mode, port, name, tid, art, rnd, cases, idx_box, stop_at):
    while time.time() < stop_at and not crashed.is_set():
        if mode in ("bounds", "all"):
            done = one_bounds(rnd, port, name, tid, art, cases, idx_box)
            if done is None:
                if mode == "bounds":
                    return
            else:
                time.sleep(0.01)
                with LOG:
                    sent_total[0] += 1
                continue
        one_chaos(rnd, port, name, tid, art)
        time.sleep(0.002)
        with LOG:
            sent_total[0] += 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", default="build")
    ap.add_argument("--mode", default="chaos", choices=["chaos", "bounds", "http", "all"])
    ap.add_argument("--minutes", type=float, default=30)
    ap.add_argument("--threads", type=int, default=6)
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--artifacts", default="artifacts")
    ap.add_argument("--dead-after", type=float, default=45)
    args = ap.parse_args()

    os.makedirs(args.artifacts, exist_ok=True)
    qlog = os.path.join(args.artifacts, "qemu.log")
    open(qlog, "wb").close()
    qemu, name, guest, kind, qlog = start_qemu(args.build, args.port, args.port + 1000, qlog)
    log(f"qemu pid {qemu.pid} accel={kind} guest={guest} name={name}")

    try:
        if not wait_ready(args.port, name, qemu, qlog):
            log("SERVER NEVER CAME UP")
            log(open(qlog, "rb").read()[-4000:].decode("latin-1", "replace"))
            return 3

        rnd = random.Random(args.seed)
        t0 = time.time()
        cases = []
        if args.mode in ("bounds", "all"):
            cases = bounds_cases(rnd, name)
            log(f"bounds cases: {len(cases)}")
        threads = []
        idx_box = [0]
        end = time.time() + args.minutes * 60
        for i in range(args.threads):
            t = threading.Thread(target=worker, daemon=True,
                                 args=(args.mode, args.port, name, i, args.artifacts,
                                       random.Random(args.seed * 1000 + i), cases, idx_box, end))
            t.start()
            threads.append(t)

        last_alive = time.time()
        reason = ""
        while time.time() < end:
            time.sleep(2)
            if args.mode == "bounds" and idx_box[0] >= len(cases) and not any(t.is_alive() for t in threads):
                log("bounds corpus exhausted")
                break
            if qemu.poll() is not None:
                reason = f"qemu exited rc={qemu.returncode}"
                break
            try:
                tail = open(qlog, "rb").read()[-20000:].decode("latin-1", "replace")
                for pat in CRASH_PAT:
                    if pat in tail:
                        reason = f"log pattern: {pat}"
                        break
            except FileNotFoundError:
                pass
            if reason:
                break
            if tls_ok(args.port, name, timeout=3):
                last_alive = time.time()
            elif time.time() - last_alive > args.dead_after:
                reason = f"no answer for {args.dead_after:.0f}s (hang?)"
                break
            log(f"sent={sent_total[0]} alive")
        else:
            reason = ""

        crashed.set()
        if reason:
            crash_reason[0] = reason
            log("CRASH:", reason)
            shutil.copyfile(qlog, os.path.join(args.artifacts, "qemu_crash.log"))
        else:
            log("clean run")

        # final health check
        healthy = qemu.poll() is None and tls_ok(args.port, name, timeout=5)
        log("final healthy:", healthy)
        meta = {"mode": args.mode, "seed": args.seed, "reason": reason, "healthy": healthy,
                "sent": sent_total[0], "accel": kind, "minutes": args.minutes,
                "elapsed_s": round(time.time() - t0, 1),
                "streams_per_min": round(sent_total[0] / max(1e-9, (time.time() - t0) / 60), 1),
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        json.dump(meta, open(os.path.join(args.artifacts, "result.json"), "w"), indent=1)
        if reason:
            return 1
        if not healthy:
            log("unhealthy without detected crash signal")
            return 2
        return 0
    finally:
        if qemu.poll() is None:
            qemu.terminate()
            try:
                qemu.wait(10)
            except subprocess.TimeoutExpired:
                qemu.kill()


if __name__ == "__main__":
    sys.exit(main())
