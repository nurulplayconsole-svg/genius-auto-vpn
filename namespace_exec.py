#!/usr/bin/env python3
"""Fail closed for every privileged Routing Panel network command, including stop."""
import os
import sys

def identity(path):
    info=os.stat(path)
    return info.st_dev,info.st_ino

def main():
    if os.geteuid()!=0 or len(sys.argv)<2 or not sys.argv[1].startswith("/"):
        raise RuntimeError("COEXIST_EXEC_ROOT_ABSOLUTE_REQUIRED")
    here=identity("/proc/self/ns/net")
    if here==identity("/proc/1/ns/net") or here!=identity("/run/netns/genius-r81"):
        raise RuntimeError("COEXIST_EXEC_NAMESPACE_REVIEW")
    os.execv(sys.argv[1],sys.argv[1:])

if __name__=="__main__":
    try:main()
    except (OSError,RuntimeError):
        print("COEXIST_EXEC_NAMESPACE_REVIEW",file=sys.stderr)
        raise SystemExit(1) from None
