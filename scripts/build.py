"""Reproducible aaPanel package. The release tag drives all version fields."""
import sys, os, zipfile, hashlib, subprocess, json, tempfile
from pathlib import Path
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'pontamanager/lib'))
import updater as u
def build(dest,tag):
    if not tag.startswith('v') or u.version(tag[1:])<u.version(u.VERSION):
        raise ValueError('Expected a stable vX.Y.Z tag at or above source version')
    dest.mkdir(parents=True,exist_ok=True)
    path=dest/'pontamanager.zip'
    with zipfile.ZipFile(path,'w') as z:
        for n in u.NAMES:
            data=(root/'pontamanager'/n).read_bytes()
            if n!='icon.png':data=data.replace(u.VERSION.encode(),tag[1:].encode())
            info=zipfile.ZipInfo('pontamanager/'+n)
            info.create_system=3
            info.external_attr=(0o100755 if n=='install.sh' else 0o100644)<<16
            z.writestr(info,data,zipfile.ZIP_DEFLATED)
    data=path.read_bytes()
    files=u.unpack(data)
    u.validate(files,tag[1:])
    subprocess.run(['sh','-n'],input=files['install.sh'],check=True)
    subprocess.run(['node','--check'],input=files['index.html'].split(b'<script>')[1].split(b'</script>')[0],check=True)
    with tempfile.TemporaryDirectory() as t:
        cli=Path(t)/'cli.py'
        cli.write_bytes(files['lib/ponta_console.py'])
        v=subprocess.check_output(['/usr/bin/python3','-I',cli,'--version'],text=True).strip()
        if not v.endswith('-pm'+tag[1:]):raise ValueError('CLI version mismatch')
    (dest/'SHA256SUMS').write_text(hashlib.sha256(data).hexdigest()+'  pontamanager.zip\n')
    return path
if __name__=='__main__':
    print(build(root/'dist',sys.argv[1] if len(sys.argv)>1 else 'v'+u.VERSION))
