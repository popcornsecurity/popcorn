#!/usr/bin/env python3
"""Isolated install, real client discovery and a synthetic MCP conversation. No model calls."""
import json
import os
from pathlib import Path
import signal
import subprocess as sp
import sys
import tempfile


def run(*cmd,stdin=None):
    r=sp.run(cmd,env=env,cwd=home,text=True,input=stdin,stdout=sp.PIPE,stderr=sp.PIPE,timeout=60)
    if r.returncode:
        raise RuntimeError((cmd,r.stdout,r.stderr))
    return r.stdout


def client(cmd,checks):
    with sp.Popen(cmd,env=env,cwd=home,text=True,stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.DEVNULL) as proc:
        counter=0
        def call(method,params):
            nonlocal counter
            counter+=1
            proc.stdin.write(json.dumps(dict(id=counter,jsonrpc="2.0",method=method,params=params))+"\n")
            proc.stdin.flush()
            while True:
                reply=json.loads(proc.stdout.readline())
                if reply.get("id")==counter:
                    assert "result" in reply,reply
                    return reply["result"]
        def timeout(*_):
            raise TimeoutError(f"Timed out waiting for {cmd}")
        previous = signal.signal(signal.SIGALRM, timeout)
        signal.alarm(60)
        try:
            checks(call)
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous)
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except sp.TimeoutExpired:
                proc.kill()


def codex_inventory(call):
    call("initialize",dict(clientInfo=dict(name="popcorn_e2e",title="Popcorn test",version="1.0"),capabilities=dict(experimentalApi=True)))
    data=call("mcpServerStatus/list",dict(serverName="popcorn"))["data"]
    status=next(x for x in data if x["name"]=="popcorn")
    assert status["serverInfo"] and status["serverInfo"]["name"]=="popcorn",status.get("toolsError")
    assert {"popcorn_start","popcorn_assess","popcorn_investigate","popcorn_schedule"}<=status["tools"].keys()
    skills=call("skills/list",dict(cwds=[str(home)]))["data"][0]["skills"]
    assert len([x for x in skills if "popcorn-local" in x["path"]])>=2,skills


def demo(call):
    call("initialize",dict(protocolVersion="2025-06-18"))
    def tool(name,**args):
        r=call("tools/call",dict(name="popcorn_"+name,arguments=args))
        assert not r.get("isError"),r
        return json.loads(r["content"][0]["text"])
    assert not tool("start",intent="demo")["aws_contacted"]
    report=tool("assess",source="demo")
    assert report["counts"]==dict(IMPACTED=1,NO_IMPACT_OBSERVED=3)
    ident=report["assessment_id"]
    assert len(tool("recommend",assessment_id=ident)["review_candidates"])==3
    assert "network-ci" in tool("investigate",assessment_id=ident)["workloads"][0]["principal"]
    assert not (home/"popcorn.yaml").exists()


def verify():
    for name in ("claude","codex"):
        if sys.platform == "darwin":
            launcher = root / f"Install in {'Claude Code' if name == 'claude' else 'Codex'}.app"
            run("codesign", "--verify", "--strict", launcher)
            src = run("osadecompile", launcher)
            assert f'set clientCommand to "{name}"' in src and "Copy first prompt" in src
        run("sh", root/"install.sh", name, stdin="yes\n")
    plugin=root/"plugins/popcorn"
    run("claude","plugin","validate","--strict",plugin)
    run("claude","plugin","validate","--strict",root/".claude-plugin/marketplace.json")
    health=run("claude","mcp","list")
    assert any("plugin:popcorn:popcorn" in line and "Connected" in line for line in health.splitlines()),health
    print("Claude Code validated manifests, loaded the package and connected to Popcorn")
    client(["codex","app-server"],codex_inventory)
    print("Codex loaded both skills and the live MCP tool list")
    installed=next((home/".codex/plugins/cache/popcorn-local/popcorn").glob("*/server/popcorn"))
    for binary in (plugin/"server/popcorn",installed):
        client([binary,"mcp","--plugin"],demo)
    print("Both engines passed the synthetic demo, ranking and investigation")


root=Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix="popcorn test ") as tmp:
    home=Path(tmp)
    env=dict(PATH=os.environ["PATH"],HOME=str(home),CODEX_HOME=str(home/".codex"),
             CLAUDE_CONFIG_DIR=str(home/".claude"),AWS_EC2_METADATA_DISABLED="true",
             CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",LANG="en_US.UTF-8")
    (home/".codex").mkdir()
    (home/".claude").mkdir()
    verify()
