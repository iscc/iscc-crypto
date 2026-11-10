from importlib import metadata

__version__ = metadata.version("iscc-crypto")


from iscc_crypto import cli as cli
from iscc_crypto.keys import *
from iscc_crypto.nonce import *
from iscc_crypto.signing import *
from iscc_crypto.verifying import *
