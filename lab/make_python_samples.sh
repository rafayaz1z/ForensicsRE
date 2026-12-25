#!/bin/bash
# LAB ONLY (rx-12): compiles tests/data/python_code/sample.py with Python 3.8 to 3.14 and builds PyInstaller programs from it.
# Run in the Ubuntu VM: bash make_python_samples.sh OUT sample.py ; our own harmless program. Pythons: ~/pys/<version>, PyInstaller: ~/pyi-<version>
set -e
out=$1; src=$(realpath "$2"); mkdir "$out"; out=$(realpath "$out")
for v in 3.8 3.9 3.10 3.11 3.12 3.13 3.14; do
  ~/pys/$v/python/bin/python3 -c "import py_compile,sys; py_compile.compile(sys.argv[1], sys.argv[2], 'sample.py', doraise=True, invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)" "$src" "$out/sample-$v.pyc"
done
mkdir "$out/src" "$out/src/helpers"
cp "$src" "$out/src/sample.py"
printf 'VALUE = 41\n\n\ndef answer(extra=1):\n    """The answer."""\n    return VALUE + extra\n' > "$out/src/helpers/__init__.py"
printf 'import helpers\nimport sample\n\nif __name__ == "__main__":\n    print("the answer", helpers.answer())\n    sample.main()\n' > "$out/src/start_here.py"
for v in 3.12 3.14; do
  (cd "$out/src"; LD_LIBRARY_PATH=$HOME/pys/$v/python/lib ~/pyi-$v/bin/python3 -m PyInstaller --onefile --name app-$v --distpath "$out" --workpath "$out/work-$v" --specpath "$out/work-$v" start_here.py) 2>&1 | tail -2
done
