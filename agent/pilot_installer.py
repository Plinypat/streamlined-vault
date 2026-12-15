"""Interactive x64 Windows pilot installer. Build only; installation requires the operator."""
import ctypes, hashlib, json, os, re, shutil, subprocess, sys, zipfile
from pathlib import Path
RUNTIME_SHA256='90905e64a840557d8c1bc4f5b74db3d7ee85e3ffb217611cac1c7813acea4159'
PORTAL='https://www.streamlinedvault.com'
TASK='Streamlined Vault Uploader'
REPAIR_SHA256='54187b538cd618fb298ec83ac3f9fb186b45cb640cc6a6179877062dc790af21'
PILOT_FILES={'Synthetic-pilot-note.txt':256,'Synthetic-pilot-17MiB.bin':17*1024*1024}

def validate_source(value,receipt=None):
    p=Path(value)
    if not p.is_absolute() or str(p).startswith(('\\\\','//')) or p.is_symlink() or (hasattr(p,'is_junction') and p.is_junction()):raise ValueError('Choose a regular local folder.')
    if not p.is_dir():raise ValueError('Choose an existing local test folder.')
    contents=list(p.iterdir())
    if contents:
        if not isinstance(receipt,dict) or set(receipt)!=set(PILOT_FILES):raise ValueError('Choose an empty pilot folder, or reuse only unchanged synthetic files from the previous setup.')
        for f in contents:
            expected=receipt.get(f.name)
            if f.name not in PILOT_FILES or f.is_symlink() or (hasattr(f,'is_junction') and f.is_junction()) or not f.is_file() or f.stat().st_size!=PILOT_FILES[f.name] or not isinstance(expected,str) or not re.fullmatch('[a-f0-9]{64}',expected) or hashlib.sha256(f.read_bytes()).hexdigest()!=expected:
                raise ValueError('The folder contains other or changed files. Choose a new empty non-patient pilot folder; existing files will not be deleted.')
    return p.resolve()

def verify_runtime(path):
    if hashlib.sha256(Path(path).read_bytes()).hexdigest()!=RUNTIME_SHA256:raise ValueError('Bundled runtime verification failed. Obtain a fresh package.')

def known_folder(folder_id):
    value=ctypes.create_unicode_buffer(260)
    if ctypes.windll.shell32.SHGetFolderPathW(None,folder_id,None,0,value)!=0 or not value.value:raise ValueError('Windows protected folder lookup failed.')
    return Path(value.value)

def system_tool(name):
    if name not in ['icacls.exe','schtasks.exe','powershell.exe']:raise ValueError('Unsupported system tool.')
    value=ctypes.create_unicode_buffer(260)
    if not ctypes.windll.kernel32.GetSystemDirectoryW(value,len(value)):raise ValueError('Windows system folder lookup failed.')
    return str(Path(value.value)/('WindowsPowerShell/v1.0/powershell.exe' if name=='powershell.exe' else name))

def verify_repair(bundle):
    path=Path(bundle)/'Repair-UploaderEnrollment.ps1'
    if not path.is_file() or hashlib.sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()!=REPAIR_SHA256:raise ValueError('Bundled recovery verification failed. Download a fresh installer.')
    return path

def require_admin():
    if sys.platform!='win32' or os.environ.get('PROCESSOR_ARCHITECTURE','').upper()=='ARM64':raise ValueError('This package supports Windows x64 only.')
    if not ctypes.windll.shell32.IsUserAnAdmin():raise ValueError('Run this installer with administrator approval.')

def repair_existing(bundle,previous_revoked=False):
    require_admin()
    if not previous_revoked:raise ValueError('Revoke the previous device in the portal and confirm that below before replacing or removing it.')
    script=verify_repair(bundle)
    command([system_tool('powershell.exe'),'-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',str(script),'-Apply','-PreviousDeviceRevoked'])

def previous_receipt(state):
    if state.is_symlink() or (hasattr(state,'is_junction') and state.is_junction()):raise ValueError('Previous state folder needs administrator review.')
    receipt=state/'pilot-checksums.json'
    if not receipt.exists():return None
    if receipt.is_symlink() or receipt.stat().st_size>4096:raise ValueError('Previous pilot receipt needs administrator review.')
    try:return json.loads(receipt.read_text(encoding='utf-8'))
    except (ValueError,UnicodeError):raise ValueError('Previous pilot receipt needs administrator review.') from None

def command(args,**kwargs):
    result=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0),**kwargs)
    if result.returncode:raise RuntimeError('A protected installation step failed. Review folder permissions and enrollment status.')
    return result

def protect(path):
    command([system_tool('icacls.exe'),str(path),'/inheritance:r','/grant:r','*S-1-5-18:(OI)(CI)F','*S-1-5-32-544:(OI)(CI)F'])

def install(source,code,bundle,replace=False,previous_revoked=False):
    require_admin()
    root=known_folder(0x26)/'Streamlined Vault Uploader';state=known_folder(0x23)/'StreamlinedVault'
    source=validate_source(source,previous_receipt(state) if replace else None)
    if any(source.is_relative_to(p.resolve()) or p.resolve().is_relative_to(source) for p in [root,state]):raise ValueError('The source folder cannot overlap the uploader program or state folders.')
    if not isinstance(code,str) or not code.strip() or len(code)>199:raise ValueError('Enter a fresh one-time enrollment credential.')
    runtime=Path(bundle)/'python-runtime.zip'
    if replace:
        verify_runtime(runtime)
        repair_existing(bundle,previous_revoked)
    if any(p.exists() or p.is_symlink() or (hasattr(p,'is_junction') and p.is_junction()) for p in [root,state]):raise ValueError('Existing setup detected. Select Replace / re-enroll or Remove local uploader.')
    query=subprocess.run([system_tool('schtasks.exe'),'/Query','/TN',TASK],stdout=subprocess.PIPE,stderr=subprocess.PIPE,creationflags=subprocess.CREATE_NO_WINDOW)
    if query.returncode==0:raise ValueError('An uploader task already exists. Review it before installing again.')
    if not replace:verify_runtime(runtime)
    for p in [root,state]:p.mkdir(parents=False,exist_ok=False);protect(p)
    for name in ['vault_agent.py','schedule.py','vault_transfer.py']:shutil.copyfile(Path(bundle)/name,root/name)
    runtime_root=root/'python';runtime_root.mkdir()
    with zipfile.ZipFile(runtime) as archive:
        for item in archive.infolist():
            destination=(runtime_root/item.filename).resolve()
            if not destination.is_relative_to(runtime_root.resolve()):raise ValueError('Runtime archive path rejected.')
        archive.extractall(runtime_root)
    (runtime_root/'python314._pth').write_text('python314.zip\n.\n..\n',encoding='ascii')
    python=runtime_root/'python.exe'
    command([str(python),'-c','import ssl,ctypes,hashlib,urllib.request; import vault_agent'])
    # Enrollment passes through stdin and never through command-line arguments.
    command([str(python),str(root/'vault_agent.py'),'enroll','--portal',PORTAL,'--config',str(state/'config.json'),'--source',str(source)],input=code.strip().encode()+b'\n')
    fixtures={}
    for name,size in PILOT_FILES.items():
        path=source/name;digest=hashlib.sha256()
        if path.exists():
            fixtures[name]=hashlib.sha256(path.read_bytes()).hexdigest();continue
        with path.open('xb') as output:
            remaining=size
            while remaining:
                data=os.urandom(min(remaining,1024*1024));output.write(data);digest.update(data);remaining-=len(data)
        fixtures[name]=digest.hexdigest()
    (state/'pilot-checksums.json').write_text(json.dumps(fixtures,indent=2),encoding='utf8')
    executable=subprocess.list2cmdline([str(python),str(root/'vault_agent.py'),'run','--config',str(state/'config.json')])
    command([system_tool('schtasks.exe'),'/Create','/TN',TASK,'/SC','ONSTART','/RU','SYSTEM','/RL','HIGHEST','/TR',executable])
    command([system_tool('schtasks.exe'),'/Run','/TN',TASK])
    return state/'pilot-checksums.json'

def main():
    import tkinter as tk
    from tkinter import filedialog,messagebox
    window=tk.Tk();window.title('Streamlined Vault - uploader setup');window.geometry('690x570');window.resizable(False,False)
    tk.Label(window,text='Streamlined Vault pilot setup',font=('Segoe UI',17,'bold')).pack(pady=14)
    tk.Label(window,text='One active uploader per computer. Replace it to change workspace.\nSelect the correct practice in the portal and confirm its schedule.\nPilot setup uses only empty folders or verified existing synthetic files.',font=('Segoe UI',10),justify='left').pack(pady=8)
    mode=tk.StringVar(value='replace' if any((known_folder(i)/n).exists() for i,n in [(0x26,'Streamlined Vault Uploader'),(0x23,'StreamlinedVault')]) else 'install');revoked=tk.BooleanVar(value=False)
    choices=tk.Frame(window);choices.pack(pady=5)
    for text,value in [('Install new','install'),('Replace / re-enroll','replace'),('Remove local uploader','remove')]:tk.Radiobutton(choices,text=text,variable=mode,value=value).pack(side='left',padx=6)
    revoked_box=tk.Checkbutton(window,text='I revoked the previous device in the portal (required for replace/remove)',variable=revoked);revoked_box.pack(pady=5)
    folder=tk.StringVar();code=tk.StringVar()
    row=tk.Frame(window);row.pack(fill='x',padx=25,pady=8);folder_input=tk.Entry(row,textvariable=folder,width=62);folder_input.pack(side='left');choose=tk.Button(row,text='Choose folder',command=lambda:folder.set(filedialog.askdirectory(mustexist=True)));choose.pack(side='right')
    tk.Label(window,text='One-time enrollment credential (not your password)').pack(anchor='w',padx=25)
    code_input=tk.Entry(window,textvariable=code,show='*',width=75);code_input.pack(padx=25,pady=7)
    status=tk.StringVar(value='Keep this computer awake and online for the scheduled pilot.')
    tk.Label(window,textvariable=status,wraplength=590).pack(padx=20,pady=8)
    def run():
        button.config(state='disabled');status.set('Installing and enrolling...');window.update_idletasks()
        try:
            bundle=Path(getattr(sys,'_MEIPASS',Path(__file__).resolve().parent))/'payload'
            action=mode.get()
            if action in ['replace','remove']:
                if not revoked.get():raise ValueError('Revoke the previous portal device and check the confirmation above.')
                if not messagebox.askyesno('Confirm local uploader change','The old uploader will stop. Its program, credentials and upload history will be archived locally. Source and cloud files will not be deleted.\n\n'+('The new code selects the replacement workspace. Old upload checkpoints will not be reused.' if action=='replace' else 'This removes the active local uploader; protected archives remain.')+'\n\nContinue?'):return
            if action=='remove':
                repair_existing(bundle,revoked.get());code.set('');status.set('Local uploader removed. Protected archives and source files were preserved.')
                messagebox.showinfo('Local uploader removed','You can now install a new uploader on this computer. Existing source files and cloud files were not deleted.');return
            receipt=install(folder.get(),code.get(),bundle,replace=action=='replace',previous_revoked=revoked.get());code.set('');status.set('Installed. Confirm device contact under the correct practice in the portal.')
            messagebox.showinfo('Uploader installed','Confirm the device is online in Streamlined Vault. Run once and verify downloads before the two nightly tests.\n\nChecksum receipt: '+str(receipt))
        except Exception as e:
            code.set('');status.set('Setup stopped. No success is claimed.');messagebox.showerror('Setup stopped',str(e) if isinstance(e,(ValueError,RuntimeError)) else 'Setup failed. Review the existing installation before retrying.')
        finally:button.config(state='normal')
    button=tk.Button(window,text='Continue with selected action',command=run,font=('Segoe UI',11));button.pack(pady=8)
    def update_mode(*args):
        removing=mode.get()=='remove'
        for widget in [folder_input,choose,code_input]:widget.config(state='disabled' if removing else 'normal')
        revoked_box.config(state='disabled' if mode.get()=='install' else 'normal')
        button.config(text={'install':'Install and enroll','replace':'Replace and enroll','remove':'Remove local uploader'}[mode.get()])
    mode.trace_add('write',update_mode);update_mode()
    window.mainloop()
if __name__=='__main__':main()
