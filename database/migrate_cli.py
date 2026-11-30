# SPDX-License-Identifier: MPL-2.0
"""Offline local-laboratory CLI. Does not start PostgreSQL or install dependencies."""
import argparse,json,re,sys
from migration import Migrator,load_package
from libpq_connection import Connection
def main():
 p=argparse.ArgumentParser()
 p.add_argument('action',choices=['check','inspect','apply','baseline'])
 p.add_argument('--manifest',required=True);p.add_argument('--bindings');p.add_argument('--database');p.add_argument('--allow-database');p.add_argument('--user');p.add_argument('--libpq-dir')
 p.add_argument('--baseline-version',type=int);p.add_argument('--expected-schema-hash');p.add_argument('--approval-reference');p.add_argument('--allow-destructive',action='store_true')
 args=p.parse_args();migrations=load_package(args.manifest)
 if args.action=='check':print(json.dumps({'versions':[m.version for m in migrations],'valid':True}));return 0
 if not args.database or not re.fullmatch('migration_lab_[a-z0-9_]+',args.database)or args.allow_database!=args.database:raise ValueError('CLI is restricted to explicitly allowlisted migration_lab_* databases')
 if not all([args.bindings,args.user,args.libpq_dir]):raise ValueError('Explicit role bindings and installed libpq required')
 bindings=json.load(open(args.bindings,encoding='utf8'))
 runner=Migrator(lambda:Connection(args.libpq_dir,args.database,args.user),migrations,bindings,allow_database=args.allow_database,allow_destructive=args.allow_destructive)
 if args.action=='inspect':out={'schema_hash':runner.inspect()}
 elif args.action=='baseline':out=runner.adopt(args.baseline_version,args.expected_schema_hash,approval_reference=args.approval_reference)
 else:out={'migrations':runner.apply()}
 print(json.dumps(out));return 0
if __name__=='__main__':
 try:raise SystemExit(main())
 except Exception as error:print(json.dumps({'status':'FAILED','code':getattr(error,'code','INVALID_CONFIGURATION')}));raise SystemExit(1)
