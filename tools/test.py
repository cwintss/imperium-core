# SPDX-License-Identifier: MPL-2.0
"""Portable offline checks. Every failed or missing prerequisite is fatal."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--lua',default=os.environ.get('LUA','lua5.4'))
    parser.add_argument('--luac',default=os.environ.get('LUAC','luac5.4'))
    args=parser.parse_args()
    for tool in (args.lua,args.luac):
        if not shutil.which(tool): raise SystemExit('Missing Lua 5.4 prerequisite: '+tool)
    env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1')
    def run(*cmd):
        subprocess.run(list(map(str,cmd)),cwd=ROOT,env=env,check=True)
    lua_files=sorted(ROOT.rglob('*.lua'))
    for path in lua_files: run(args.luac,'-p',path)
    print(f'SYNTAX PASS {len(lua_files)} Lua files',flush=True)
    for path in sorted(ROOT.rglob('*.py')):
        compile(path.read_text(encoding='utf-8'),str(path),'exec')
    print('PYTHON SYNTAX PASS',flush=True)
    run(args.lua,ROOT/'tests/run.lua')
    fixture=subprocess.run([args.lua,str(ROOT/'tests/run.lua'),'--fixture-failure'],cwd=ROOT,env=env,
                           stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    if fixture.returncode!=1 or 'FAILED 1' not in fixture.stdout:
        raise SystemExit('Failure fixture did not prove a real exit-1 test failure')
    print('FAILURE EXIT PASS (expected exit 1)',flush=True)
    run(sys.executable,'-B',ROOT/'tests/migrations/test_policy.py','-q')
    run(sys.executable,'-B',ROOT/'tests/test_release_tools.py','-q')
    run(sys.executable,'-B',ROOT/'database/migrate_cli.py','check','--manifest',
        ROOT/'database/migrations/manifest.json')
    print('OFFLINE CHECKS PASS',flush=True)
if __name__=='__main__': main()
