import hashlib,json,shutil,sys,tempfile,unittest,zipfile
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from pilot_installer import validate_source,verify_runtime,install,system_tool,repair_existing,PILOT_FILES
class InstallerSafety(unittest.TestCase):
    def test_supported_tools_resolve_without_recursion_or_path_lookup(self):
        calls=[]
        def system_directory(buffer,size):
            calls.append(size);buffer.value=r'C:\Windows\System32';return len(buffer.value)
        windows=SimpleNamespace(kernel32=SimpleNamespace(GetSystemDirectoryW=system_directory))
        with patch('pilot_installer.ctypes.windll',windows,create=True):
            for name in ['icacls.exe','schtasks.exe','powershell.exe']:
                expected='WindowsPowerShell/v1.0/powershell.exe' if name=='powershell.exe' else name
                self.assertEqual(system_tool(name),str(Path(r'C:\Windows\System32')/expected))
            self.assertEqual(len(calls),3)
            for name in ['cmd.exe','../icacls.exe',r'C:\other\schtasks.exe']:
                with self.assertRaises(ValueError):system_tool(name)
            self.assertEqual(len(calls),3)
    def test_failed_system_folder_lookup_stops_installation(self):
        windows=SimpleNamespace(kernel32=SimpleNamespace(GetSystemDirectoryW=lambda buffer,size:0))
        with patch('pilot_installer.ctypes.windll',windows,create=True):
            with self.assertRaises(ValueError):system_tool('schtasks.exe')
    def test_rejects_nonempty_and_relative_sources(self):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d);self.assertEqual(validate_source(d),folder.resolve())
            (folder/'existing.txt').write_text('existing data')
            with self.assertRaises(ValueError):validate_source(d)
        with self.assertRaises(ValueError):validate_source('relative')
    def test_runtime_tampering_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            archive=Path(d)/'runtime.zip';archive.write_bytes(b'not a trusted runtime')
            with self.assertRaises(ValueError):verify_runtime(archive)
    def test_preexisting_state_folder_is_never_reused_or_repermissioned(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);source=base/'test-source';source.mkdir();programs=base/'programs';programs.mkdir();state=base/'state';state.mkdir();(state/'StreamlinedVault').mkdir()
            fake_windows=SimpleNamespace(shell32=SimpleNamespace(IsUserAnAdmin=lambda:True))
            with patch.dict('pilot_installer.os.environ',{'ProgramFiles':str(programs),'ProgramData':str(state),'PROCESSOR_ARCHITECTURE':'AMD64'}),patch('pilot_installer.sys.platform','win32'),patch('pilot_installer.known_folder',side_effect=lambda n: programs if n==0x26 else state),patch('pilot_installer.ctypes.windll',fake_windows,create=True),patch('pilot_installer.command') as command:
                with self.assertRaises(ValueError):install(source,'one-time-code',base)
                command.assert_not_called()
    def test_empty_enrollment_never_executes_installation_commands(self):
        with tempfile.TemporaryDirectory() as d,patch('pilot_installer.command') as command:
            with self.assertRaises(ValueError):install(d,'',Path(d))
            command.assert_not_called()
    def test_recovery_requires_confirmation_and_verified_bundled_helper(self):
        with tempfile.TemporaryDirectory() as d,patch('pilot_installer.require_admin'),patch('pilot_installer.system_tool',return_value='absolute-powershell'),patch('pilot_installer.command') as command:
            bundle=Path(d)
            with self.assertRaises(ValueError):repair_existing(bundle,False)
            helper=bundle/'Repair-UploaderEnrollment.ps1'
            helper.write_text('untrusted replacement')
            with self.assertRaises(ValueError):repair_existing(bundle,True)
            command.assert_not_called()
            shutil.copyfile(Path(__file__).resolve().parents[2]/'tools'/'Repair-UploaderEnrollment.ps1',helper)
            repair_existing(bundle,True)
            args=command.call_args.args[0]
            self.assertEqual(args[0],'absolute-powershell')
            self.assertIn(str(helper),args)
            self.assertIn('-PreviousDeviceRevoked',args)
    def test_only_matching_synthetic_files_can_be_reused(self):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d);note=folder/'Synthetic-pilot-note.txt';note.write_bytes(b'x'*256)
            receipt={name:'0'*64 for name in PILOT_FILES};receipt[note.name]=hashlib.sha256(note.read_bytes()).hexdigest()
            self.assertEqual(validate_source(folder,receipt),folder.resolve())
            note.write_bytes(b'y'*256)
            with self.assertRaises(ValueError):validate_source(folder,receipt)
            note.write_bytes(b'x'*256);(folder/'other-file.txt').write_text('leave untouched')
            with self.assertRaises(ValueError):validate_source(folder,receipt)
            self.assertEqual((folder/'other-file.txt').read_text(),'leave untouched')
    def test_replacement_archives_old_state_and_creates_fresh_enrollment(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);programs=base/'programs';programs.mkdir();data=base/'data';data.mkdir();source=base/'source';source.mkdir();bundle=base/'bundle';bundle.mkdir()
            root=programs/'Streamlined Vault Uploader';root.mkdir();state=data/'StreamlinedVault';state.mkdir()
            (root/'old-code').write_text('old');(state/'source-old.json').write_text('old-workspace-checkpoint');(state/'credential.dpapi').write_bytes(b'synthetic-old-secret')
            note=source/'Synthetic-pilot-note.txt';note.write_bytes(b'x'*256)
            receipt={name:'0'*64 for name in PILOT_FILES};receipt[note.name]=hashlib.sha256(note.read_bytes()).hexdigest();(state/'pilot-checksums.json').write_text(json.dumps(receipt))
            for name in ['vault_agent.py','schedule.py','vault_transfer.py']:(bundle/name).write_text('synthetic bundled source')
            with zipfile.ZipFile(bundle/'python-runtime.zip','w') as archive:archive.writestr('python.exe',b'synthetic runtime')
            order=[];calls=[]
            def repair(path,confirmed):
                self.assertTrue(confirmed);order.append('archive')
                root.rename(programs/'retired-program');state.rename(data/'retired-state')
            def command(args,**kwargs):
                calls.append((args,kwargs))
                if 'enroll' in args:
                    self.assertEqual(kwargs['input'],b'fresh-test-code\n');self.assertNotIn('fresh-test-code',args)
                    config=Path(args[args.index('--config')+1]);config.write_text(json.dumps({'workspace':'correct-workspace','device':'new-device'}));(config.parent/'credential.dpapi').write_bytes(b'synthetic-new-secret')
                return SimpleNamespace(returncode=0)
            with patch('pilot_installer.require_admin'),patch('pilot_installer.known_folder',side_effect=lambda n:programs if n==0x26 else data),patch('pilot_installer.verify_runtime',side_effect=lambda p:order.append('verify-runtime')),patch('pilot_installer.repair_existing',side_effect=repair),patch('pilot_installer.system_tool',side_effect=lambda n:n),patch('pilot_installer.subprocess.run',return_value=SimpleNamespace(returncode=1)),patch('pilot_installer.subprocess.CREATE_NO_WINDOW',0,create=True),patch('pilot_installer.command',side_effect=command):
                install(source,'fresh-test-code',bundle,replace=True,previous_revoked=True)
            self.assertEqual(order,['verify-runtime','archive'])
            self.assertEqual(json.loads((state/'config.json').read_text())['workspace'],'correct-workspace')
            self.assertFalse((state/'source-old.json').exists())
            self.assertTrue((data/'retired-state'/'source-old.json').exists())
            self.assertEqual((data/'retired-state'/'credential.dpapi').read_bytes(),b'synthetic-old-secret')
            self.assertEqual(note.read_bytes(),b'x'*256)
            self.assertTrue(any('/Run' in a for a,k in calls))
    def test_missing_code_cannot_archive_existing_setup(self):
        with tempfile.TemporaryDirectory() as d,patch('pilot_installer.require_admin'),patch('pilot_installer.known_folder',return_value=Path(d)),patch('pilot_installer.repair_existing') as repair:
            source=Path(d)/'source';source.mkdir()
            with self.assertRaises(ValueError):install(source,'',Path(d),replace=True,previous_revoked=True)
            repair.assert_not_called()
if __name__=='__main__':unittest.main()
