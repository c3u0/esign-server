#!/usr/bin/env python3
# Helpers IPA : analyse, modifications, injection dylib, extraction .deb. Utilise lief (venv).
import sys, os, json, zipfile, plistlib, shutil, tempfile, subprocess, argparse

def app_root(d):
    p = os.path.join(d, 'Payload')
    for n in sorted(os.listdir(p)):
        if n.endswith('.app'):
            return os.path.join(p, n)
    raise SystemExit('Payload/*.app introuvable')

def safe_extract(z, dest):
    for m in z.infolist():
        n = m.filename
        if n.startswith('/') or '..' in n.split('/'):
            raise SystemExit('archive suspecte: ' + n)
    z.extractall(dest)

def load_plist(p):
    with open(p, 'rb') as f:
        return plistlib.load(f)

def save_plist(p, d):
    with open(p, 'rb') as f:
        head = f.read(8)
    fmt = plistlib.FMT_BINARY if head.startswith(b'bplist') else plistlib.FMT_XML
    with open(p, 'wb') as f:
        plistlib.dump(d, f, fmt=fmt)

def macho_entitlements(path):
    try:
        out = subprocess.run([os.environ.get('PLUMESIGN') or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'bin', 'plumesign'), 'mach-o', '--entitlements', path], capture_output=True, timeout=60, env=dict(os.environ, RUST_LOG='error')).stdout.decode('utf8', 'replace')
        i = out.find('<?xml')
        if i < 0: i = out.find('<plist')
        if i < 0: return {}
        j = out.rfind('</plist>')
        return plistlib.loads(out[i:j + 8].encode())
    except Exception:
        return {}

def analyze(ipa):
    size = os.path.getsize(ipa)
    tmp = tempfile.mkdtemp(prefix='ipa-')
    try:
        with zipfile.ZipFile(ipa) as z:
            safe_extract(z, tmp)
        app = app_root(tmp)
        info = load_plist(os.path.join(app, 'Info.plist'))
        exe = info.get('CFBundleExecutable')
        ent = macho_entitlements(os.path.join(app, exe)) if exe and os.path.exists(os.path.join(app, exe)) else {}
        prov_ent = None
        pp = os.path.join(app, 'embedded.mobileprovision')
        fw = sorted(os.listdir(os.path.join(app, 'Frameworks'))) if os.path.isdir(os.path.join(app, 'Frameworks')) else []
        ext = []
        for sub in ('PlugIns', 'Extensions'):
            p = os.path.join(app, sub)
            if os.path.isdir(p): ext += [sub + '/' + x for x in sorted(os.listdir(p))]
        watch = sorted(os.listdir(os.path.join(app, 'Watch'))) if os.path.isdir(os.path.join(app, 'Watch')) else []
        icons = [x for x in os.listdir(app) if x.lower().endswith('.png')]
        return {
            'size': size, 'bundleId': info.get('CFBundleIdentifier'), 'name': info.get('CFBundleDisplayName') or info.get('CFBundleName'),
            'executable': exe, 'shortVersion': info.get('CFBundleShortVersionString'), 'buildVersion': info.get('CFBundleVersion'),
            'minimumOS': info.get('MinimumOSVersion'), 'supportedDevices': info.get('UISupportedDevices'),
            'signed': os.path.exists(os.path.join(app, '_CodeSignature')) or os.path.exists(pp), 'hasProvision': os.path.exists(pp),
            'entitlements': ent, 'frameworks': fw, 'extensions': ext, 'watch': watch, 'pngCount': len(icons),
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

def deb_dylibs(deb, outdir):
    tmp = tempfile.mkdtemp(prefix='deb-')
    try:
        subprocess.run(['dpkg-deb', '-x', deb, tmp], check=True, timeout=120)
        found = []
        for root, _, files in os.walk(tmp):
            for f in files:
                if f.endswith('.dylib'):
                    src = os.path.join(root, f)
                    dst = os.path.join(outdir, f)
                    shutil.copy2(src, dst)
                    found.append(dst)
        return found
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

def lief_add_dylib(binary, load_path):
    import lief
    fat = lief.MachO.parse(binary)
    if fat is None: raise SystemExit('binaire Mach-O illisible: ' + binary)
    for b in fat:
        names = [l.name for l in b.libraries]
        if load_path in names: continue
        b.add_library(load_path)
    fat.write(binary)

def modify(ipa, out, opts, dylibs):
    tmp = tempfile.mkdtemp(prefix='ipa-')
    try:
        with zipfile.ZipFile(ipa) as z:
            safe_extract(z, tmp)
        app = app_root(tmp)
        ip = os.path.join(app, 'Info.plist')
        info = load_plist(ip)
        changes = []
        if opts.get('name'):
            info['CFBundleDisplayName'] = opts['name']; info['CFBundleName'] = opts['name']; changes.append('nom')
        if opts.get('shortVersion'):
            info['CFBundleShortVersionString'] = opts['shortVersion']; changes.append('version')
        if opts.get('buildVersion'):
            info['CFBundleVersion'] = opts['buildVersion']; changes.append('build')
        if opts.get('removeSupportedDevices') and 'UISupportedDevices' in info:
            del info['UISupportedDevices']; changes.append('UISupportedDevices retiré')
        if opts.get('minOS'):
            info['MinimumOSVersion'] = opts['minOS']; changes.append('MinimumOSVersion=' + opts['minOS'])
        save_plist(ip, info)
        if opts.get('icon') and os.path.exists(opts['icon']):
            # remplace les icônes PNG de la racine + CFBundleIcons -> fichiers simples
            n = 0
            for f in os.listdir(app):
                if f.lower().endswith('.png') and ('icon' in f.lower() or f.lower().startswith('appicon')):
                    shutil.copyfile(opts['icon'], os.path.join(app, f)); n += 1
            if n == 0:
                shutil.copyfile(opts['icon'], os.path.join(app, 'Icon.png')); n = 1
            info = load_plist(ip)
            info['CFBundleIcons'] = {'CFBundlePrimaryIcon': {'CFBundleIconFiles': ['Icon'] if not any('icon' in f.lower() for f in os.listdir(app) if f.endswith('.png')) else info.get('CFBundleIcons', {}).get('CFBundlePrimaryIcon', {}).get('CFBundleIconFiles', ['Icon'])}}
            changes.append('icône (%d fichier(s), iOS peut garder l\'icône de Assets.car)' % n)
        if opts.get('removeExtensions'):
            for sub in ('PlugIns', 'Extensions', 'Watch', 'AppClips'):
                p = os.path.join(app, sub)
                if os.path.isdir(p): shutil.rmtree(p); changes.append(sub + ' retiré')
        injected = []
        if dylibs:
            exe = info.get('CFBundleExecutable')
            main = os.path.join(app, exe)
            fwdir = os.path.join(app, 'Frameworks'); os.makedirs(fwdir, exist_ok=True)
            for dl in dylibs:
                base = os.path.basename(dl)
                shutil.copyfile(dl, os.path.join(fwdir, base))
                lief_add_dylib(main, '@executable_path/Frameworks/' + base)
                injected.append(base)
            changes.append('dylib injecté: ' + ', '.join(injected))
        # rezip (on retire l'ancienne signature : elle sera refaite par plumesign)
        if os.path.exists(out): os.remove(out)
        with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
            for root, dirs, files in os.walk(tmp):
                for f in files:
                    full = os.path.join(root, f)
                    z.write(full, os.path.relpath(full, tmp))
        return {'changes': changes, 'injected': injected}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

if __name__ == '__main__':
    a = argparse.ArgumentParser()
    a.add_argument('cmd'); a.add_argument('args', nargs='*')
    o = a.parse_args()
    if o.cmd == 'analyze':
        print(json.dumps(analyze(o.args[0]), default=str))
    elif o.cmd == 'deb':
        print(json.dumps(deb_dylibs(o.args[0], o.args[1])))
    elif o.cmd == 'modify':
        ipa, out, optsjson = o.args[0], o.args[1], o.args[2]
        opts = json.loads(optsjson)
        print(json.dumps(modify(ipa, out, opts, opts.get('dylibs') or [])))
    elif o.cmd == 'inject-check':
        pass
