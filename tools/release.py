# SPDX-License-Identifier: MPL-2.0
"""Verify an exact source allowlist and build a deterministic source package."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib
import zipfile

ROOT=Path(__file__).resolve().parents[1]
META={'release-manifest.json','SHA256SUMS'}
def sha(data): return hashlib.sha256(data).hexdigest()
def files():
    result={}
    for path in sorted(ROOT.rglob('*')):
        rel=path.relative_to(ROOT).as_posix()
        if '.git' in path.relative_to(ROOT).parts: continue
        if path.is_symlink(): raise ValueError('Symlinks are not release files: '+rel)
        if path.is_file() and rel not in META: result[rel]=path
    return dict(sorted(result.items()))
def scan(entries):
    # Conservative local patterns, plus manual review. Not a security certification.
    rules={
      'machine path':re.compile(r'(?i)(?:[a-z]:[\\/](?:Users|Program Files)|/(?:home|Users)/)'),
      'access token':re.compile(r'(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|nwpat_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})'),
      'private key':re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
      'credential URL':re.compile(r'(?i)(?:postgres(?:ql)?|mysql|https?)://[^/\s:@]+:[^/\s@]+@'),
    }
    for rel,path in entries.items():
        if path.suffix.lower() in {'.exe','.dll','.so','.zip','.log','.png','.uasset','.uexp','.pyc'}:
            raise ValueError('Non-source artifact: '+rel)
        if path.name in {'AGENTS.md','CLAUDE.md','PROJECT_STATE.md','HANDOFF_LOG.md','DECISIONS.md','config.json','Config.toml'}:
            raise ValueError('Local/internal file: '+rel)
        text=path.read_text(encoding='utf-8')
        if '\x00' in text: raise ValueError('Binary file: '+rel)
        for label,rule in rules.items():
            if rule.search(text): raise ValueError(label+' detected in '+rel)
        if path.suffix in {'.lua','.py','.sql','.toml'} and 'SPDX-License-Identifier: MPL-2.0' not in text.splitlines()[:3]:
            # Match comment prefixes as well.
            if not any('SPDX-License-Identifier: MPL-2.0' in l for l in text.splitlines()[:3]):
                raise ValueError('Missing source license: '+rel)
def snapshot():
    entries=files();scan(entries)
    version=json.loads((ROOT/'project.json').read_text())['version']
    package=tomllib.loads((ROOT/'src/imperium-core/Package.toml').read_text())
    if package['meta']['version']!=version: raise ValueError('Version mismatch')
    return {'format':1,'project':'imperium-core','version':version,'license':'MPL-2.0',
      'excludes':['release-manifest.json','SHA256SUMS','.git/'],
      'files':[{'path':rel,'bytes':path.stat().st_size,'sha256':sha(path.read_bytes())} for rel,path in entries.items()]}
def verify():
    actual=snapshot();expected=json.loads((ROOT/'release-manifest.json').read_text())
    if actual!=expected: raise ValueError('Release manifest differs from the complete file tree')
    sums=''.join(f"{r['sha256']}  {r['path']}\n" for r in actual['files'])
    sums+=sha((ROOT/'release-manifest.json').read_bytes())+'  release-manifest.json\n'
    if (ROOT/'SHA256SUMS').read_text()!=sums: raise ValueError('SHA256SUMS mismatch')
    print(f"MANIFEST PASS {len(actual['files'])} files; SHA256SUMS also binds the manifest")
    return actual
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=['manifest','verify','build'])
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    if args.action=='manifest':
        data=snapshot()
        (ROOT/'release-manifest.json').write_text(json.dumps(data,indent=2)+'\n',encoding='utf-8',newline='\n')
        sums=''.join(f"{r['sha256']}  {r['path']}\n" for r in data['files'])
        sums+=sha((ROOT/'release-manifest.json').read_bytes())+'  release-manifest.json\n'
        (ROOT/'SHA256SUMS').write_text(sums,encoding='utf-8',newline='\n')
        print('Manifest generated; review the complete list before committing')
        return
    data=verify()
    if args.action=='build':
        if not args.output: raise ValueError('--output outside repository is required')
        out=args.output.resolve()
        if out==ROOT or ROOT in out.parents: raise ValueError('Output must be outside repository')
        out.mkdir(parents=True,exist_ok=True)
        target=out/f"imperium-core-{data['version']}.zip"
        if target.exists(): raise ValueError('Refuse to overwrite existing package')
        entries={r['path']:ROOT/r['path'] for r in data['files'] if r['path'].startswith('src/imperium-core/')}
        payload={rel.removeprefix('src/imperium-core/'):p.read_bytes() for rel,p in entries.items()}
        for name in ('LICENSE','THIRD_PARTY_NOTICES.md'):
            payload[name]=(ROOT/name).read_bytes()
        payload['README.md']=(ROOT/'distribution/PACKAGE_README.md').read_bytes()
        # Ready to install in safe bootstrap mode; contains no local settings.
        payload['Server/config.json']=(ROOT/'examples/config.bootstrap.example.json').read_bytes()
        payload['PACKAGE_SHA256SUMS']=''.join(sha(v)+'  '+k+'\n' for k,v in sorted(payload.items())).encode()
        with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_DEFLATED) as z:
            for name,content in sorted(payload.items()):
                info=zipfile.ZipInfo(name,date_time=(2026,1,1,0,0,0))
                info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100644<<16
                z.writestr(info,content)
        print(json.dumps({'package':target.name,'sha256':sha(target.read_bytes()),'entries':len(payload)}))
if __name__=='__main__':
    try: main()
    except (ValueError,OSError) as error:
        print('RELEASE CHECK FAILED: '+str(error),file=sys.stderr);sys.exit(1)
