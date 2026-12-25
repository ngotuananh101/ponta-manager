#!/bin/sh
set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
umask 077
[ "$(id -u)" = 0 ] || { echo "Root required"; exit 1; }
lib=/usr/local/lib/pontamanager
src=/www/server/panel/plugin/pontamanager
case "${1:-}" in
install|update|upgrade)
    /usr/bin/python3 -I -c 'import sys;sys.exit(0 if sys.version_info >= (3,10) else "Python 3.10+ required")'
    [ -d /run/systemd/system ] || { echo "systemd required"; exit 1; }
    [ ! -L "$lib" ] && [ ! -L "$src" ] && [ ! -L "$src/lib" ] || exit 1
    if [ -e "$lib" ] && { [ ! -f "$lib/.ponta" ] || [ -L "$lib/.ponta" ]; }; then echo "Unmanaged destination"; exit 1; fi
    for file in "$src/lib/manager.py" "$src/lib/ponta_console.py" "$src/lib/updater.py"; do
        [ -f "$file" ] && [ ! -L "$file" ] || exit 1
    done
    /usr/bin/python3 -I -B - "$src/lib" "$lib" <<'PY'
from pathlib import Path
import sys, os, stat, re, runpy, contextlib
src,lib=map(Path,sys.argv[1:])
for name in ('ponta_console.py','manager.py','updater.py'):
    compile((src/name).read_bytes(),name,'exec')
m=runpy.run_path(str(src/'manager.py'))
c=m['c']
c.root()
c.require(Path(c.__file__).resolve()==(src/'ponta_console.py').resolve(),'Unexpected CLI source')
app=c.APP
for directory in (c.PM_HOME,m['SNAPS'],c.BACKUP,app.parent,lib):
    c.require(not directory.is_symlink(),f'Unsafe directory: {directory}')
    if not directory.exists():
        directory.mkdir(mode=0o700 if directory!=app.parent else 0o755,parents=True)
        if directory==app.parent:directory.chmod(0o755)
    st=directory.stat()
    c.require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,f'Unsafe directory: {directory}')
    if directory!=app.parent:
        c.require(not st.st_mode&0o077,f'Private directory required: {directory}')
c.regular(lib/'.ponta')
if not (lib/'.ponta').exists():c.put(lib/'.ponta','Ponta Manager\n',0o600)
with contextlib.ExitStack() as stack:
    for key in ('pontamanager-change','ponta-maintenance-manager','ponta-console-fw',c.HOST_LOCK,c.NB_LOCK):
        stack.enter_context(c.lock(key))
    m['check_pending']()
    c.regular(app)
    if app.exists():
        old=app.read_bytes()
        c.require(b'# Managed application: ponta-console' in old[:512],f'Unmanaged file: {app}')
        old_ver=re.search(rb'(?m)^VERSION = "([0-9.]+)(?:-pm([0-9.]+))?"',old)
        if old_ver:
            old_parts=tuple(tuple(map(int,(part or b'0').split(b'.'))) for part in old_ver.groups())
            new_parts=tuple(tuple(map(int,part.split('.'))) for part in c.VERSION.split('-pm'))
            c.require(old_parts<=new_parts,'A newer CLI is installed. Install the matching plugin release.')
    cli=(src/'ponta_console.py').read_bytes()
    files={app:(cli,0o755),lib/'ponta_console.py':(cli,0o600),lib/'manager.py':((src/'manager.py').read_bytes(),0o600)}
    files[lib/'updater.py']=((src/'updater.py').read_bytes(),0o600)
    marker='# Managed by Ponta Manager updater'
    for suffix,body in {
        'service':'[Unit]\nDescription=Ponta release check\nAfter=network-online.target\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 -I -B /usr/local/lib/pontamanager/manager.py check-release\nTimeoutStartSec=90\nUMask=0077\nNoNewPrivileges=yes',
        'timer':'[Unit]\nDescription=Check for Ponta updates daily\n[Timer]\nOnActiveSec=1min\nOnUnitActiveSec=24h\n[Install]\nWantedBy=timers.target'
    }.items():
        unit=c.UNIT/('pontamanager-check.'+suffix)
        c.regular(unit)
        c.require(not unit.exists() or c.read(unit).startswith(marker+'\n'),'Unmanaged update unit')
        files[unit]=((marker+'\n'+body+'\n').encode(),0o644)
    changes={}
    for path,(data,mode) in files.items():
        c.regular(path)
        if not path.exists() or path.read_bytes()!=data or path.stat().st_uid!=0 or stat.S_IMODE(path.stat().st_mode)!=mode:
            changes[path]=(data,mode)
    def verify():
        c.require(c.run('/usr/bin/python3','-I',app,'--version')==c.VERSION,'CLI version check failed')
        c.require(c.run('/usr/bin/python3','-I','-B','-c',
            'import runpy,sys; m=runpy.run_path(sys.argv[1]); print(m["c"].VERSION if m["attached"]() else "mismatch")',
            lib/'manager.py')==c.VERSION,'Plugin and CLI do not match')
    with c.transaction(changes) if changes else contextlib.nullcontext():
        for path,(data,mode) in changes.items():
            c.put(path,data,mode)
        verify()
    try:
        c.run(*c.SYS,'daemon-reload')
        c.run(*c.SYS,'enable','--now','pontamanager-check.timer')
    except c.Error as exc:
        print('Manual update checks only:',exc)
    print('Ponta Manager 1.5.0 / Ponta Console',c.VERSION,'ready')
PY
    ;;
uninstall|remove)
    if [ ! -L "$lib" ] && [ -f "$lib/.ponta" ]; then
        for unit in /etc/systemd/system/pontamanager-check.timer /etc/systemd/system/pontamanager-check.service; do
            if [ -f "$unit" ] && [ ! -L "$unit" ] && [ "$(head -n1 "$unit")" = '# Managed by Ponta Manager updater' ]; then
                case "$unit" in
                    *.timer) systemctl disable --now pontamanager-check.timer || true;;
                    *.service) : ;; # Removed below, after disabling the timer.
                    *) echo "Unexpected unit: $unit" >&2; exit 1;;
                esac
                rm -f "$unit"
            fi
        done
        systemctl daemon-reload || true
        rm -f "$lib/updater.py" "$lib/manager.py" "$lib/ponta_console.py"
    fi
    echo "Plugin removed. CLI, configuration, timers, firewall and local backups retained."
    ;;
*) echo 'install.sh install|uninstall'; exit 2;;
esac
