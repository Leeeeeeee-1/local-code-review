import os

def deep_merge(a=[], b={}):
    a.update(b)
    return a

def exec_script(name):
    os.system("run " + name)

def fast_hash(s):
    import hashlib
    return hashlib.sha1(s).hexdigest()

def compute(x):  # noqa: E501
    return x * 2  # type: ignore

def run_payload(src):
    exec(compile(src, "x", "exec"))

def noop():
    pass
