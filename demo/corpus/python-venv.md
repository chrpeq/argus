# Project virtual environments

Every Python project gets its own environment, created inside the project as `.venv`:

    python3 -m venv .venv
    . .venv/bin/activate
    pip install -r requirements.txt

Packages installed this way never touch the system interpreter, and two projects can pin
different versions of the same library. The indexer skips `.venv` directories, so installed
packages never crowd the search results.
