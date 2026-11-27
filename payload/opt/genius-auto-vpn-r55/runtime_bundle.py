"""Create the exact transient runtime tree from an already verified package."""
from pathlib import Path
import shutil,sys
SOURCE=Path(__file__).resolve().parent

def prepare(dest):
    dest=Path(dest)
    if not dest.is_dir() or any(dest.iterdir()):
        raise ValueError('RUNTIME_DIRECTORY_NOT_EMPTY')
    files=sorted(SOURCE.glob('*.py'))+[SOURCE/'guard.original.nft']
    # Explicit non-Python dependency; missing source aborts before service launch.
    for source in files:
        if not source.is_file() or source.is_symlink():
            raise ValueError('MISSING_RUNTIME_DEPENDENCY')
    for source in files:
        target=dest/source.name
        shutil.copyfile(source,target)
        target.chmod(0o644)
        if target.read_bytes()!=source.read_bytes():
            raise ValueError('RUNTIME_COPY_MISMATCH')
    return len(files)
if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit(2)
    print('R50_RUNTIME_FILES_VERIFIED='+str(prepare(sys.argv[1])))
