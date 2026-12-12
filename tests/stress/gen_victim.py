#!/usr/bin/env python3
import argparse
import hashlib
import os
import sys


def generate(path, count, salt):
    out = []
    add = out.append
    add("#include <stddef.h>")
    add("#include <stdint.h>")
    add("")
    add("const int stress_salt = %d;" % salt)
    add("const int stress_count = %d;" % count)
    add("")
    for i in range(count):
        add("__attribute__((visibility(\"protected\"), noinline, no_stack_protector))")
        add("int fn_%d(int x) {" % i)
        add("\tvolatile int v[40];")
        add("\tv[0] = x;")
        add("\tv[1] = %d;" % i)
        add("\tv[2] = stress_salt;")
        add("\treturn v[0] + v[1] + v[2];")
        add("}")
        add("")
    for i in range(count):
        add("int stress_nano_%d(int x) {" % i)
        add("\treturn fn_%d(x);" % i)
        add("}")
        add("")
    add("void *stress_table[%d] = {" % count)
    for i in range(count):
        add("\t(void *)fn_%d," % i)
    add("};")
    add("")
    add("const char *stress_name[%d] = {" % count)
    for i in range(count):
        add('\t"fn_%d",' % i)
    add("};")
    add("")
    add("void *stress_stub_table[%d] = {" % count)
    for i in range(count):
        add("\t(void *)stress_nano_%d," % i)
    add("};")
    add("")
    data = "\n".join(out)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(data)
    os.replace(tmp, path)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def main(argv=None):
    ap = argparse.ArgumentParser(description="generate the stress victim module")
    ap.add_argument("output", help="path of stress_victim.c")
    ap.add_argument("--count", type=int, default=2000,
                    help="number of exported functions (default 2000)")
    ap.add_argument("--salt", type=lambda v: int(v, 0), default=0x5A5A,
                    help="salt added by every function (default 0x5A5A)")
    ns = ap.parse_args(argv)
    if ns.count < 1 or ns.count > 100000:
        ap.error("--count must be between 1 and 100000")
    digest = generate(ns.output, ns.count, ns.salt)
    print("generated %s count=%d salt=%d sha256=%s"
          % (ns.output, ns.count, ns.salt, digest))
    return 0


if __name__ == "__main__":
    sys.exit(main())
