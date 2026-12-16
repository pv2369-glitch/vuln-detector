from pathlib import Path
import zipfile
root=Path(__file__).resolve().parents[1]
target=root/"artifacts"/"api.zip"
target.parent.mkdir(exist_ok=True)
with zipfile.ZipFile(target,"w",zipfile.ZIP_DEFLATED) as archive:
    for file in sorted((root/"api").glob("*.py")):
        archive.write(file,file.relative_to(root))
print(target)
