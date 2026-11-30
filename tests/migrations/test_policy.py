# SPDX-License-Identifier: MPL-2.0
from pathlib import Path
import sys,json,hashlib,tempfile,unittest
R=Path(__file__).resolve().parents[2];sys.path.insert(0,str(R/'database'))
from migration import Migration,MigrationError,Migrator,canonical,digest,load_package,validate_sql,statements
class MigrationPolicyTests(unittest.TestCase):
 def test_bundle_hashes_and_versions(self):self.assertEqual([m.version for m in load_package(R/'database/migrations/manifest.json')],list(range(1,28)))
 def test_crlf_canonicalization(self):self.assertEqual(canonical(b'SELECT 1;\r\n'),'SELECT 1;\n')
 def test_bom_rejected(self):
  with self.assertRaises(MigrationError):canonical(b'\xef\xbb\xbfSELECT 1;')
 def test_dollar_function_body_not_transaction_escape(self):validate_sql("CREATE FUNCTION f() RETURNS void AS $$BEGIN NULL;END$$ LANGUAGE plpgsql;")
 def test_nested_comments_and_strings_not_false_controls(self):validate_sql("/* outer /* COMMIT; */ end */ SELECT 'ROLLBACK;'; -- BEGIN;\n")
 def test_top_level_commit_rejected(self):
  with self.assertRaises(MigrationError):validate_sql('CREATE TABLE x(id int);COMMIT;')
 def test_nontransactional_rejected(self):
  for sql in ['CREATE INDEX CONCURRENTLY x ON y(id);','VACUUM y;','CREATE DATABASE nope;','ALTER SYSTEM SET port=1;']:
   with self.assertRaises(MigrationError):validate_sql(sql)
 def test_unterminated_sql_rejected(self):
  for sql in ["SELECT 'x",'DO $body$BEGIN NULL;','/* comment']:
   with self.assertRaises(MigrationError):validate_sql(sql)
 def test_escape_string_conservatively_rejected(self):
  with self.assertRaises(MigrationError):validate_sql("SELECT E'foo\\bar';")
 def package(self,mutate):
  with tempfile.TemporaryDirectory()as d:
   root=Path(d);sql='SELECT 1;';(root/'x.sql').write_text(sql)
   item={'version':1,'name':'example','file':'x.sql','sha256':digest(sql),'api':1,'transactional':True,'risk':'schema','recovery_plan':'Forward fix/restore.'}
   data={'format':1,'migrations':[item]};mutate(data,root);p=root/'manifest.json';p.write_text(json.dumps(data));return load_package(p)
 def test_file_hash_mismatch(self):
  with self.assertRaisesRegex(MigrationError,'FILE_HASH_MISMATCH'):self.package(lambda data,root:(root/'x.sql').write_text('SELECT 2;'))
 def test_duplicate_version(self):
  with self.assertRaisesRegex(MigrationError,'INVALID_VERSION'):self.package(lambda data,root:data['migrations'].append(dict(data['migrations'][0])))
 def test_version_gap(self):
  with self.assertRaisesRegex(MigrationError,'NONCONTIGUOUS'):self.package(lambda data,root:data['migrations'][0].update(version=2))
 def test_path_escape(self):
  with self.assertRaisesRegex(MigrationError,'INVALID_PATH'):self.package(lambda data,root:data['migrations'][0].update(file='../x.sql'))
 def test_nontransactional_manifest(self):
  with self.assertRaisesRegex(MigrationError,'NONTRANSACTIONAL'):self.package(lambda data,root:data['migrations'][0].update(transactional=False))
 def test_unknown_role_placeholder_before_connection(self):
  m=Migration(1,'unknown',digest('SELECT __MISSING__;'),'SELECT __MISSING__;')
  r=Migrator(lambda:(_ for _ in()).throw(AssertionError('Connected before validation')),[m],{'MIGRATOR':'test_migrator'},allow_database='migration_lab_test')
  with self.assertRaisesRegex(MigrationError,'UNBOUND_ROLE'):r.apply()
 def test_duplicate_role_binding(self):
  m=Migration(1,'test',digest('SELECT 1;'),'SELECT 1;')
  with self.assertRaisesRegex(MigrationError,'ALIASED_ROLES'):Migrator(None,[m],{'MIGRATOR':'test','OWNER':'test'},allow_database='migration_lab_test')
 def test_required_allowlist(self):
  with self.assertRaisesRegex(MigrationError,'ALLOWLIST'):Migrator(None,[],{},allow_database='')
 def test_explicit_baseline_required(self):
  m=Migration(1,'test',digest('SELECT 1;'),'SELECT 1;');r=Migrator(None,[m],{'MIGRATOR':'test'},allow_database='migration_lab_test')
  with self.assertRaisesRegex(MigrationError,'EXPLICIT_BASELINE'):r.adopt(1,None,approval_reference='')
if __name__=='__main__':unittest.main()
