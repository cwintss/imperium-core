# SPDX-License-Identifier: MPL-2.0
"""Regression checks for install-time boundaries; no server or database needed."""
import importlib.util
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('provision',ROOT/'ops/deploy/provision.py')
provision=importlib.util.module_from_spec(spec)
spec.loader.exec_module(provision)

class InstallBoundaries(unittest.TestCase):
    def test_release_manifest_order_is_platform_independent(self):
        spec=importlib.util.spec_from_file_location('release',ROOT/'tools/release.py')
        release=importlib.util.module_from_spec(spec);spec.loader.exec_module(release)
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            (base/'a.txt').write_text('lowercase')
            (base/'B.txt').write_text('uppercase')
            with patch.object(release,'ROOT',base):
                self.assertEqual(list(release.files()),['B.txt','a.txt'])

    def test_existing_config_is_preserved_before_creating_install(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d); server=base/'package/Server';server.mkdir(parents=True)
            (server/'Index.lua').write_text('-- fixture')
            (server/'config.json').write_text('KEEP')
            args=SimpleNamespace(bin=str(base/'absent'),root=str(base/'new-install'),port=55432,
                database='migration_lab_example',profile='lab',package=str(server.parent),role_prefix='example_')
            with self.assertRaisesRegex(SystemExit,'config.*exists'):
                provision.provision(args)
            self.assertEqual((server/'config.json').read_text(),'KEEP')
            self.assertFalse((base/'new-install').exists())

    def test_private_files_are_exclusive_and_permissions_are_restricted(self):
        with tempfile.TemporaryDirectory() as d:
            vault=Path(d)/'secrets'
            provision.private_directory(vault)
            p=vault/'sample.pgpass';provision.write_private(p,'synthetic\n')
            with self.assertRaises(FileExistsError): provision.write_private(p,'overwrite')
            self.assertEqual(p.read_text(),'synthetic\n')
            if os.name!='nt':
                self.assertEqual(vault.stat().st_mode&0o777,0o700)
                self.assertEqual(p.stat().st_mode&0o777,0o600)
            else:
                import subprocess
                acl=subprocess.check_output(['icacls',str(vault)],text=True)
                self.assertNotIn('(I)',acl)

if __name__=='__main__': unittest.main()
