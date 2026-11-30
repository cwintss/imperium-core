# SPDX-License-Identifier: MPL-2.0
"""Fresh-cluster installation and existing SQL regressions. Never uses a live cluster."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
CASES=('registration','character_slots','character_document','save_completion',
       'runtime_liveness','operations_recovery','protection_gates','orphan_save')
sys.path.insert(0,str(ROOT/'database'))
from libpq_connection import Connection
from migration import Migrator,load_package,literal

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--pg-bin',type=Path,required=True)
    parser.add_argument('--work',type=Path,required=True)
    parser.add_argument('--cases',nargs='+',choices=CASES,default=CASES)
    args=parser.parse_args()
    if not __debug__: raise SystemExit('Assertions must remain enabled')
    work=args.work.resolve()
    if work.exists() or work==ROOT or ROOT in work.parents:
        raise SystemExit('Use a new work directory outside repository')
    with socket.socket() as s:
        s.bind(('127.0.0.1',55432))
    work.mkdir(parents=True)
    package=work/'package';shutil.copytree(ROOT/'src/imperium-core',package)
    install=work/'install';exe='.exe' if os.name=='nt' else ''
    ctl_exe=args.pg_bin/f'pg_ctl{exe}'
    def ctl(action,mode='fast'):
        cmd=[str(ctl_exe),'-D',str(install/'pgdata'),'-w','-t','60']
        cmd+=['-l',str(work/'postgres.log'),'start'] if action=='start' else ['-m',mode,'stop']
        with (work/'control.log').open('ab') as log:
            subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,check=True)
    results=[]
    def check(name,fn):
        try: fn()
        except Exception:
            results.append({'name':name,'status':'FAIL'});raise
        results.append({'name':name,'status':'PASS'});print('PASS '+name,flush=True)
    try:
        subprocess.run([sys.executable,'-B',str(ROOT/'ops/deploy/provision.py'),'--bin',str(args.pg_bin),
            '--root',str(install),'--database','migration_lab_release','--package',str(package)],check=True,
            stdout=(work/'provision.json').open('w'),timeout=600)
        summary=json.loads((install/'install.json').read_text())
        assert summary['migrations']==27
        assert 'password' not in (package/'Server/config.json').read_text().lower()
        os.environ['PGPASSFILE']=str(install/'secrets/admin.pgpass')
        def admin(db,statement):
            h=Connection(args.pg_bin,db,'imperium_admin')
            try: return h.q(statement)
            finally: h.close()
        migrations=load_package(ROOT/'database/migrations/manifest.json')
        keys=set(re.findall(r'__([A-Z_]+)__','\n'.join(m.sql for m in migrations)))|{'MIGRATOR'}
        roles={k:'imperium_'+k.lower() for k in keys}
        # Temporary fixture logins only; the installer leaves non-application owners NOLOGIN.
        logins={k for k in keys if k.endswith('_APP') or k in {'MIGRATOR','READER','OTHER'}}
        passfile=install/'secrets/test.pgpass'
        lines=(install/'secrets/admin.pgpass').read_text().splitlines()
        lines=[line.replace(':migration_lab_release:',':*:') for line in lines]
        for k in sorted(logins-{'MIGRATOR'}):
            password=secrets.token_hex(24)
            admin('postgres',f'ALTER ROLE {roles[k]} LOGIN PASSWORD {literal(password)}')
            lines.append(f'127.0.0.1:55432:*:{roles[k]}:{password}')
        fd=os.open(passfile,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,'w') as f:f.write('\n'.join(lines)+'\n')
        os.environ['PGPASSFILE']=str(passfile)
        def connection(db,key):return Connection(args.pg_bin,db,roles[key])
        def query(db,statement,key):
            h=connection(db,key)
            try:return h.q(statement)
            finally:h.close()
        created=[]
        def database(label):
            name='migration_lab_'+label;assert re.fullmatch('[a-z_][a-z0-9_]{0,62}',name)
            admin('postgres',f'CREATE DATABASE {name} OWNER {roles["MIGRATOR"]}')
            hba=install/'pgdata/pg_hba.conf'
            hba.write_text('host '+name+' imperium_admin,'+','.join(roles[k] for k in sorted(logins))+
                ' 127.0.0.1/32 scram-sha-256\n'+hba.read_text())
            admin('postgres','SELECT pg_reload_conf()')
            admin(name,f'REVOKE ALL ON DATABASE {name} FROM PUBLIC')
            admin(name,f'GRANT CONNECT ON DATABASE {name} TO '+','.join(roles[k]for k in sorted(logins)))
            created.append(name)
            return name
        def engine(db,bundle):
            return Migrator(lambda:connection(db,'MIGRATOR'),bundle,roles,allow_database=db)
        for name in args.cases:
            spec=importlib.util.spec_from_file_location(name,ROOT/'tests/postgres_cases'/f'{name}.py')
            cases=importlib.util.module_from_spec(spec);spec.loader.exec_module(cases)
            cases.run(database,engine,migrations,admin,query,connection,ctl,roles,check)
        print('POSTGRES CHECKS PASS '+str(len(results)),flush=True)
    finally:
        if (install/'pgdata/postmaster.pid').exists():ctl('stop')
        (work/'results.json').write_text(json.dumps(results,indent=2)+'\n')
if __name__=='__main__':main()
