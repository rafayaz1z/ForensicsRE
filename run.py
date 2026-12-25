import sys

from forensicsre.core.pycheck import python_problem

if __name__ == "__main__":
    problem = python_problem()
    if problem:
        sys.stderr.write(problem + "\n")
        sys.exit(1)
    from forensicsre.cli import main
    sys.exit(main())
