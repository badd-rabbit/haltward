import os, pty, select, shutil, tempfile, time, pathlib
here = pathlib.Path(__file__).resolve().parent
def run(argv, hook, paste, start):
    d = tempfile.mkdtemp(); bad = f"{d}/bad"; good = f"{d}/good"
    pid, fd = pty.fork()
    if pid == 0:
        os.environ["PS1"] = "$ "; os.environ["TERM"] = "xterm"; os.environ["HISTFILE"] = f"{d}/hist"
        os.execv(argv[0], argv)
    out = b""
    def send(s, t=0.8):
        nonlocal out
        os.write(fd, s.encode()); end = time.time() + t
        while time.time() < end:
            if select.select([fd], [], [], 0.1)[0]:
                try: new = os.read(fd, 65536)
                except OSError: return
                out += new
                # fish and PowerShell ask the terminal questions and wait for the answers.
                if b"\x1b[6n" in new: os.write(fd, b"\x1b[1;1R")
                if b"\x1b[c" in new or b"\x1b[0c" in new: os.write(fd, b"\x1b[?62c")
    send("", start); send(f"{'.' if hook.endswith('ps1') else 'source'} '{here/hook}'\r")
    cmd = f"echo EVILMARK | tee {bad}"
    if paste: send(f"\x1b[200~{cmd}\x1b[201~"); send("\r")
    else: send(cmd + "\r")
    send(f"echo ok | tee {good}\r"); send("exit\r")
    try: os.kill(pid, 9)
    except ProcessLookupError: pass
    os.waitpid(pid, 0)
    return (not (os.path.exists(bad) and os.path.getsize(bad))), os.path.exists(bad), os.path.exists(good), b"stopped" in out
brew = "/opt/homebrew/bin:/usr/local/bin"
shells = [
    ("zsh", "/bin/zsh", ["-f", "-i"], "hook.zsh", 0.8),
    ("bash 3.2", "/bin/bash", ["--norc", "-i"], "hook.bash", 0.8),
    ("newer bash", shutil.which("bash", path=brew), ["--norc", "-i"], "hook.bash", 0.8),
    ("fish", shutil.which("fish", path=brew), ["--no-config", "-i"], "hook.fish", 3),
    ("PowerShell", shutil.which("pwsh", path=brew), ["-NoProfile", "-NoLogo"], "hook.ps1", 5),
]
for name, program, args, hook, start in shells:
    if not program:
        print(f"{name:11} not installed, not tested")
        continue
    for paste in (False, True):
        b, e, g, m = run([program, *args], hook, paste, start)
        print(f"{name:11} {'pasted' if paste else 'typed ':6} blocked={b} bad_file_created={e} normal_runs={g} message={m}")
