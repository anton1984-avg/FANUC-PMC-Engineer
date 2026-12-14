"""PMC ladder password support: inspect, verified decode, set/remove on copies.

Design rules taken from the verified method document:

* reading is allowed first; the password is never guessed;
* a slot that does not solve is reported as unreadable, not as garbage;
* any write goes to a **new copy**, original images are never modified;
* setting/changing a password uses the documented ``Compile /password=...``
  path on a decompiled project, not byte patching;
* removing a password by bytes requires a registered layout and a no-password
  donor/constant, and says clearly that it opens the file, not the station.
"""

from .codec import (  # noqa: F401
    NO_PW_BLOCK,
    BasisError,
    decode_password,
    encode_password,
    load_basis,
)
from .status import inspect_password  # noqa: F401
from .patch import unlock_image  # noqa: F401
from .safety import validate_new_output, validate_password_text  # noqa: F401
