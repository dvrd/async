"""Where the interop scripts find this library.

The programs they build import it as shared:async, so each build needs a
shared collection whose `async` is this checkout's src directory.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def collection(directory, others=None):
    """Create <directory>/shared with async linked to this checkout.

    `others` is a collection that provides further libraries, such as surf or
    saba. They are linked beside async; an async entry in it is ignored, so
    the programs always build against this checkout.
    """
    shared = Path(directory) / 'shared'
    shared.mkdir()
    (shared / 'async').symlink_to(ROOT / 'src', target_is_directory=True)
    if others:
        for entry in sorted(Path(others).iterdir()):
            if entry.name != 'async':
                (shared / entry.name).symlink_to(entry.resolve(), target_is_directory=entry.is_dir())
    return shared


def flag(directory, others=None):
    """The compiler flag for `collection`."""
    return '-collection:shared=' + str(collection(directory, others))
