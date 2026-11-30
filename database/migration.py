# SPDX-License-Identifier: MPL-2.0
"""Offline PostgreSQL migration foundation. Not imported by Core, never uses a pool.
Connection factory must own a single pinned synchronous connection. CLI/lab owns credentials.
No automatic down migrations, retries, installation or production database discovery.
"""
from pathlib import Path
from dataclasses import dataclass
import hashlib,json,re,uuid

class MigrationError(Exception):
 def __init__(self,code):self.code=code;super().__init__(code)
def digest(value):return hashlib.sha256(value.encode('utf8')).hexdigest()
def canonical(raw):
 try:text=raw.decode('utf8').replace('\r\n','\n')
 except UnicodeDecodeError:raise MigrationError('INVALID_UTF8')
 if '\r'in text or text.startswith('\ufeff'):raise MigrationError('INVALID_ENCODING')
 return text
def literal(v):return "'"+str(v).replace("'","''")+"'"
def role(v):
 if not isinstance(v,str)or not re.fullmatch('[a-z_][a-z0-9_]{0,62}',v):raise MigrationError('INVALID_ROLE')
 return '"'+v+'"'
def statements(sql):
 """Top-level tokenization; skip quoted strings/identifiers, nested comments and dollar bodies.
 This is transaction policy validation for trusted reviewed SQL, NOT a SQL security sandbox.
 """
 out=[];tokens=[];i=0;n=len(sql)
 while i<n:
  if sql.startswith('--',i):
   end=sql.find('\n',i);i=n if end<0 else end+1;continue
  if sql.startswith('/*',i):
   depth=1;i+=2
   while i<n and depth:
    if sql.startswith('/*',i):depth+=1;i+=2
    elif sql.startswith('*/',i):depth-=1;i+=2
    else:i+=1
   if depth:raise MigrationError('UNTERMINATED_SQL')
   continue
  ch=sql[i]
  if ch in "'\"":
   quote=ch;i+=1;closed=False
   while i<n:
    if sql[i]==quote:
     if i+1<n and sql[i+1]==quote:i+=2;continue
     i+=1;closed=True;break
    # Escaped strings are deliberately rejected; use standard_conforming_strings.
    if sql[i]=='\\'and quote=="'":raise MigrationError('ESCAPED_SQL_STRING_UNSUPPORTED')
    i+=1
   if not closed:raise MigrationError('UNTERMINATED_SQL')
   continue
  if ch=='$':
   m=re.match(r'\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$',sql[i:])
   if m:
    delim=m.group();end=sql.find(delim,i+len(delim))
    if end<0:raise MigrationError('UNTERMINATED_SQL')
    i=end+len(delim);continue
  if ch==';':
   if tokens:out.append(tokens);tokens=[]
   i+=1;continue
  m=re.match(r'[A-Za-z_][A-Za-z0-9_]*',sql[i:])
  if m:tokens.append(m.group().upper());i+=len(m.group());continue
  i+=1
 if tokens:out.append(tokens)
 return out
def validate_sql(sql):
 for ts in statements(sql):
  first=ts[0];start=' '.join(ts[:3])
  if first in {'BEGIN','COMMIT','END','ROLLBACK','ABORT','SAVEPOINT','RELEASE','VACUUM','CLUSTER','DISCARD','LOAD'}or start.startswith(('START TRANSACTION','PREPARE TRANSACTION','SET SESSION AUTHORIZATION','RESET SESSION AUTHORIZATION','ALTER SYSTEM','CREATE DATABASE','DROP DATABASE','CREATE TABLESPACE','DROP TABLESPACE')):
   raise MigrationError('TRANSACTION_POLICY')
  if 'CONCURRENTLY'in ts or(first=='COPY'and'PROGRAM'in ts):raise MigrationError('NONTRANSACTIONAL_UNSUPPORTED')
@dataclass(frozen=True)
class Migration:
 version:int;name:str;sha256:str;sql:str;api:int=1;risk:str='schema';recovery_plan:str='Forward fix or restore after separate approval.'
def load_package(path):
 path=Path(path).resolve();root=path.parent
 try:data=json.loads(path.read_text(encoding='utf8'))
 except(Exception,):raise MigrationError('INVALID_MANIFEST')
 if data.get('format')!=1 or not isinstance(data.get('migrations'),list)or not data['migrations']:raise MigrationError('INVALID_MANIFEST')
 migrations=[];seen=set()
 for item in data['migrations']:
  if type(item.get('version'))is not int or item['version']<1 or item['version']in seen:raise MigrationError('INVALID_VERSION')
  if item.get('transactional')is not True:raise MigrationError('NONTRANSACTIONAL_UNSUPPORTED')
  f=(root/item['file']).resolve()
  if not f.is_relative_to(root)or f.suffix!='.sql':raise MigrationError('INVALID_PATH')
  sql=canonical(f.read_bytes());h=digest(sql)
  if h!=item.get('sha256'):raise MigrationError('FILE_HASH_MISMATCH')
  validate_sql(sql)
  name=item.get('name');api=item.get('api');risk=item.get('risk');plan=item.get('recovery_plan')
  if not isinstance(name,str)or not re.fullmatch('[a-z0-9_]{1,80}',name)or type(api)is not int or api<1 or risk not in {'schema','destructive'}or not isinstance(plan,str)or not plan:raise MigrationError('INVALID_MANIFEST')
  migrations.append(Migration(item['version'],name,h,sql,api,risk,plan));seen.add(item['version'])
 if [m.version for m in migrations]!=list(range(1,len(migrations)+1)):raise MigrationError('NONCONTIGUOUS_PACKAGE')
 return tuple(migrations)

META="""CREATE SCHEMA imperium_migrations;
CREATE TABLE imperium_migrations.history(
 version bigint PRIMARY KEY,name text NOT NULL,content_hash text NOT NULL,binding_hash text NOT NULL,
 schema_hash text NOT NULL,api integer NOT NULL,origin text NOT NULL CHECK(origin IN('APPLIED','BASELINED')),
 operation_id uuid NOT NULL,reference text NOT NULL DEFAULT '',
 executed_by name NOT NULL DEFAULT session_user,applied_at timestamptz NOT NULL DEFAULT clock_timestamp());
CREATE TABLE imperium_migrations.audit(
 attempt uuid PRIMARY KEY,operation_id uuid NOT NULL,version bigint,content_hash text,outcome text NOT NULL,
 code text NOT NULL,executed_by name NOT NULL DEFAULT session_user,recorded_at timestamptz NOT NULL DEFAULT clock_timestamp());
REVOKE ALL ON SCHEMA imperium_migrations FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA imperium_migrations FROM PUBLIC;"""

class Migrator:
 def __init__(self,connect,migrations,bindings,*,allow_database,catalog_sql=None,allow_destructive=False):
  if not allow_database or not isinstance(allow_database,str):raise MigrationError('DATABASE_ALLOWLIST_REQUIRED')
  self.connect=connect;self.migrations=tuple(migrations);self.bindings=dict(bindings);self.database=allow_database;self.allow_destructive=allow_destructive
  if [m.version for m in self.migrations]!=list(range(1,len(self.migrations)+1))or not self.migrations:raise MigrationError('NONCONTIGUOUS_PACKAGE')
  if any(digest(m.sql)!=m.sha256 for m in self.migrations):raise MigrationError('FILE_HASH_MISMATCH')
  if any(type(m.api)is not int or m.api<1 or m.risk not in {'schema','destructive'}or not re.fullmatch('[a-z0-9_]{1,80}',m.name)for m in self.migrations):raise MigrationError('INVALID_MANIFEST')
  if len(set(bindings.values()))!=len(bindings):raise MigrationError('ALIASED_ROLES_UNSUPPORTED')
  if 'MIGRATOR'not in bindings:raise MigrationError('MIGRATION_IDENTITY_REQUIRED')
  for k,v in bindings.items():
   if not re.fullmatch('[A-Z_]+',k):raise MigrationError('INVALID_BINDING')
   role(v)
  self.binding_hash=digest(json.dumps(self.bindings,sort_keys=True,separators=(',',':')))
  self.catalog_sql=catalog_sql or Path(__file__).with_name('catalog.sql').read_text(encoding='utf8')
  self.c=None
  self.in_transaction=False
  self.locked=False
  self.committing=False;self.operation=None
 def _render(self,m):
  text=m.sql
  for k,v in self.bindings.items():text=text.replace('__'+k+'__',role(v))
  if re.search(r'__[A-Z_]+__',text):raise MigrationError('UNBOUND_ROLE')
  validate_sql(text);return text
 def _code(self,error):
  return error.code if isinstance(error,MigrationError)else getattr(error,'code','CONNECTION_UNKNOWN')
 def _catalog(self):
  sql=self.catalog_sql.replace('__ROLE_NAMES__',','.join(literal(v)for v in sorted(self.bindings.values())))
  rows=self.c.q(sql);text=json.dumps(rows,ensure_ascii=False,separators=(',',':'))
  for alias,name in sorted(self.bindings.items(),key=lambda kv:-len(kv[1])):
   text=re.sub(r'(?<![A-Za-z0-9_])'+re.escape(name)+r'(?![A-Za-z0-9_])','ROLE_'+alias,text)
  return digest(text)
 def _bootstrap(self):
  exists=self.c.q("SELECT count(*) FROM pg_namespace WHERE nspname='imperium_migrations'")[0][0]=='1'
  if not exists:
   self.c.q('BEGIN');self.in_transaction=True;self.c.q(META);self.c.q('COMMIT');self.in_transaction=False
  else:
   tables=self.c.q("SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='imperium_migrations' AND c.relkind='r' ORDER BY c.relname")
   if tables!=[['audit'],['history']]:raise MigrationError('METADATA_INVALID')
   if self.c.q("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname='imperium_migrations'")!=[[self.bindings['MIGRATOR']]]:raise MigrationError('METADATA_OWNER_MISMATCH')
 def _open(self):
  self.in_transaction=False;self.committing=False;self.locked=False;self.operation=None
  self.c=self.connect()
  if getattr(self.c,'migration_pinned',False)is not True:raise MigrationError('PINNED_CONNECTION_REQUIRED')
  row=self.c.q('SELECT current_database(),session_user::text,pg_backend_pid()::text')[0]
  if row[0]!=self.database:raise MigrationError('DATABASE_NOT_ALLOWED')
  if row[1]!=self.bindings['MIGRATOR']:raise MigrationError('MIGRATION_ROLE_REQUIRED')
  owners=[v for k,v in self.bindings.items()if k.endswith('FN')or k=='OWNER']
  for k,v in self.bindings.items():
   if k=='APP'or k.endswith('_APP'):
    if self.c.q('SELECT rolsuper::text,rolbypassrls::text,rolcreaterole::text,rolcreatedb::text FROM pg_roles WHERE rolname='+literal(v))!=[['false']*4]:raise MigrationError('UNSAFE_APP_ROLE')
    for owner in owners:
     if self.c.q('SELECT pg_has_role('+literal(v)+','+literal(owner)+",'MEMBER')::text")==[['true']]:raise MigrationError('UNSAFE_APP_MEMBERSHIP')
  self.pid=row[2]
  self.c.q("SET statement_timeout='15s';SET lock_timeout='5s';SET search_path=pg_catalog;SET standard_conforming_strings=on")
  self.c.q('SELECT pg_advisory_lock(18765,931)')
  self.locked=True
  self._bootstrap()
 def _close(self):
  if self.c:
   try:
    if self.in_transaction:self.c.q('ROLLBACK');self.in_transaction=False
    self.c.q('RESET ROLE')
    if self.locked:self.c.q('SELECT pg_advisory_unlock(18765,931)');self.locked=False
   except Exception:pass
   self.c.close();self.c=None
 def _audit(self,version,sha,outcome,code):
  operation=self.operation or str(uuid.uuid4())
  self.c.q('INSERT INTO imperium_migrations.audit(attempt,operation_id,version,content_hash,outcome,code) VALUES('+','.join([literal(uuid.uuid4()),literal(operation),str(version)if version is not None else'NULL',literal(sha),literal(outcome),literal(code)])+')')
 def _ledger(self):
  return self.c.q('SELECT h.version::text,h.name,h.content_hash,h.binding_hash,h.schema_hash,h.api::text,h.origin FROM imperium_migrations.history h ORDER BY h.version')
 def _history_hash(self,version):return digest(json.dumps([(m.version,m.sha256,m.api)for m in self.migrations if m.version<=version],separators=(',',':')))
 def _security(self):
  app_roles=[v for k,v in self.bindings.items()if k=='APP'or k.endswith('_APP')]
  for app in app_roles:
   if self.c.q("SELECT count(*)::text FROM pg_namespace n WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema' AND has_schema_privilege("+literal(app)+",n.oid,'CREATE')")!=[['0']]:raise MigrationError('APP_DDL_PRIVILEGE')
   if self.c.q("SELECT count(*)::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema' AND c.relkind IN('r','p') AND has_table_privilege("+literal(app)+",c.oid,'INSERT,UPDATE,DELETE,TRUNCATE')")!=[['0']]:raise MigrationError('APP_TABLE_WRITE_PRIVILEGE')
   if self.c.q("SELECT count(*)::text FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema' AND c.relkind IN('r','p') AND a.attnum>0 AND NOT a.attisdropped AND has_column_privilege("+literal(app)+",c.oid,a.attnum,'INSERT,UPDATE')")!=[['0']]:raise MigrationError('APP_COLUMN_WRITE_PRIVILEGE')
  rows=self.c.q("SELECT p.prosecdef::text,r.rolsuper::text,r.rolbypassrls::text,r.rolcanlogin::text,coalesce(array_to_string(p.proconfig,';'),'') FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_roles r ON r.oid=p.proowner WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema'")
  for sec,superuser,bypass,login,config in rows:
   if sec=='true'and(superuser!='false'or bypass!='false'or login!='false'or not re.search(r'(?:^|;)search_path=pg_catalog, [a-z_]+(?:, [a-z_]+)*, pg_temp(?:;|$)',config)or'public'in config or'$user'in config):raise MigrationError('UNSAFE_DEFINER')
  if self.c.q("SELECT count(*)::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema' AND EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE')")!=[['0']]:raise MigrationError('PUBLIC_FUNCTION_EXECUTE')
 def _check(self,history):
  if not history:return
  baseline=0;expected=[]
  for row in history:
   v=int(row[0]);m=next((x for x in self.migrations if x.version==v),None)
   if m is None:raise MigrationError('SCHEMA_VERSION_TOO_NEW')
   sha=self._history_hash(v)if row[6]=='BASELINED'else m.sha256
   expected_name='baseline_'+m.name if row[6]=='BASELINED'else m.name
   if row[1]!=expected_name or row[2]!=sha or row[3]!=self.binding_hash or row[5]!=str(m.api):raise MigrationError('APPLIED_HASH_MISMATCH')
   if row[6]=='BASELINED':
    if baseline or expected:raise MigrationError('HISTORY_ORDER_INVALID')
    baseline=v
   else:expected.append(v)
  if expected!=list(range(baseline+1,int(history[-1][0])+1)):raise MigrationError('HISTORY_GAP')
  if self._catalog()!=history[-1][4]:raise MigrationError('SCHEMA_DRIFT')
  if self.c.q("SELECT count(*)::text FROM imperium_migrations.history h WHERE NOT EXISTS(SELECT 1 FROM imperium_migrations.audit a WHERE a.operation_id=h.operation_id AND a.outcome=h.origin AND a.content_hash=h.content_hash)")!=[['0']]:raise MigrationError('HISTORY_AUDIT_MISMATCH')
 def inspect(self):
  try:self._open();return self._catalog()
  finally:self._close()
 def adopt(self,version,expected_schema_hash,*,approval_reference):
  if not isinstance(expected_schema_hash,str)or not re.fullmatch('[a-f0-9]{64}',expected_schema_hash)or not isinstance(approval_reference,str)or not 1<=len(approval_reference)<=256:raise MigrationError('EXPLICIT_BASELINE_REQUIRED')
  m=next((m for m in self.migrations if m.version==version),None)
  if not m:raise MigrationError('INVALID_BASELINE_VERSION')
  try:
   self._open()
   if self._ledger():raise MigrationError('BASELINE_ALREADY_MANAGED')
   if self._catalog()!=expected_schema_hash:raise MigrationError('BASELINE_SCHEMA_MISMATCH')
   self._security()
   self.operation=str(uuid.uuid4());self._audit(version,self._history_hash(version),'STARTED','BASELINE_REFERENCE')
   self.c.q('BEGIN');self.in_transaction=True;h=self._catalog()
   self.c.q('INSERT INTO imperium_migrations.history(version,name,content_hash,binding_hash,schema_hash,api,origin,operation_id,reference) VALUES('+','.join([str(version),literal('baseline_'+m.name),literal(self._history_hash(version)),literal(self.binding_hash),literal(h),str(m.api),literal('BASELINED'),literal(self.operation),literal(approval_reference)])+')')
   self._audit(version,self._history_hash(version),'BASELINED','EXPLICIT_REFERENCE');self.committing=True;self.c.q('COMMIT');self.committing=False;self.in_transaction=False
   return {'baseline':version,'schema_hash':h}
  except Exception as error:
   if self.c:
    try:
     if self.in_transaction:self.c.q('ROLLBACK');self.in_transaction=False
     self.c.q('RESET ROLE');self._audit(version,self._history_hash(version),'UNKNOWN'if self.committing else'FAILED',self._code(error))
    except Exception:pass
   if self.committing:raise MigrationError('MIGRATION_OUTCOME_UNKNOWN')from None
   raise
  finally:self._close()
 def apply(self):
  results=[];active=None
  # Validate every body before executing the first migration.
  rendered={m.version:self._render(m)for m in self.migrations}
  try:
   self._open();history=self._ledger();self._check(history)
   if not history:
    domains=self.c.q("SELECT nspname FROM pg_namespace WHERE nspname NOT LIKE 'pg_%' AND nspname NOT IN('information_schema','public','imperium_migrations')")
    public_objects=self.c.q("SELECT ((SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public')+(SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public')+(SELECT count(*) FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname='public'))::text")[0][0]
    if domains or public_objects!='0':raise MigrationError('UNMANAGED_SCHEMA')
   head=int(history[-1][0])if history else 0
   for m in self.migrations:
    active=m
    self.operation=str(uuid.uuid4())
    if m.version<=head:self._audit(m.version,m.sha256,'SKIPPED','ALREADY_APPLIED');results.append((m.version,'SKIPPED'));continue
    if m.risk=='destructive'and not self.allow_destructive:raise MigrationError('DESTRUCTIVE_APPROVAL_REQUIRED')
    if history:self._check(self._ledger())
    if self.c.q('SELECT pg_backend_pid()::text')!=[[self.pid]]:raise MigrationError('CONNECTION_CHANGED')
    self._audit(m.version,m.sha256,'STARTED','TRANSACTIONAL')
    self.c.q('BEGIN');self.in_transaction=True;self.c.q(rendered[m.version]);self.c.q('RESET ROLE');self._security()
    h=self._catalog()
    self.c.q('INSERT INTO imperium_migrations.history(version,name,content_hash,binding_hash,schema_hash,api,origin,operation_id) VALUES('+','.join([str(m.version),literal(m.name),literal(m.sha256),literal(self.binding_hash),literal(h),str(m.api),literal('APPLIED'),literal(self.operation)])+')')
    self._audit(m.version,m.sha256,'APPLIED','OK');self.committing=True;self.c.q('COMMIT');self.committing=False;self.in_transaction=False;results.append((m.version,'APPLIED'));head=m.version;history=self._ledger()
   return results
  except Exception as error:
   if self.c:
    try:
     if self.in_transaction:self.c.q('ROLLBACK');self.in_transaction=False
     self.c.q('RESET ROLE');self._audit(active.version if active else None,active.sha256 if active else'','UNKNOWN'if self.committing else'FAILED',self._code(error))
    except Exception:pass # Connection/COMMIT outcome unknown: reconnect and inspect ledger; no automatic retry.
   if self.committing:raise MigrationError('MIGRATION_OUTCOME_UNKNOWN')from None
   raise
  finally:self._close()
