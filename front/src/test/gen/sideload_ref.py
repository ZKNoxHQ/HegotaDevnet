import json, sys, binascii, os
fx = json.load(open(sys.argv[1] + "/fx.json"))
import ledgerblue.deployed as dep
import ledgerblue.ecWrapper as ew
from ledgerblue.hexLoader import HexLoader
from ledgerblue.hexParser import IntelHexParser, IntelHexPrinter
from ledgerblue.hashApp import compute_app_hash
# deterministic randomness
dep.os.urandom = lambda n: bytes.fromhex(fx["nonce"])
_orig = ew.PrivateKey.__init__
def pk_init(self, privkey=None, *a, **k):
    if privkey is None: privkey = bytes.fromhex(fx["eph"])
    _orig(self, privkey, *a, **k)
dep.PrivateKey.__init__ = pk_init
log = []
class Dongle:
    def exchange(self, apdu):
        apdu = bytes(apdu); log.append(apdu.hex())
        if apdu[:2] == b"\xe0\x50": return bytearray(b"\x00\x00\x00\x01" + bytes.fromhex(fx["deviceNonce"]))
        if apdu[:4] == b"\xe0\x52\x00\x00": return bytearray.fromhex(fx["cert0"])
        if apdu[:4] == b"\xe0\x52\x80\x00": return bytearray.fromhex(fx["cert1"])
        return bytearray()
    def apduMaxDataSize(self): return 255
T = 0x33100004
d = Dongle()
secret = dep.getDeployedSecretV2(d, bytearray.fromhex(fx["root"]), T)
loader = HexLoader(d, 0xE0, True, secret)
loader.deleteApp(b"TESTAPP")
printer = IntelHexPrinter(IntelHexParser(sys.argv[1] + "/app.hex"))
dataSize, ipSize, api, flags = 64, 32, 25, 0x800
code_length = printer.maxAddr() - printer.minAddr() - dataSize - ipSize
boot = printer.getBootAddr()
if boot > printer.minAddr(): boot -= printer.minAddr()
loader.createApp(code_length, api, dataSize, ipSize, flags, boot | 1)
loader.load(0x0, 0xF0, printer, targetId=T, targetVersion="")
h, _ = compute_app_hash(sys.argv[1] + "/app.hex", T, api, flags, dataSize, ipSize)
print("HASH", h)
loader.commit(None)  # signature compared separately (python ecdsa is randomized)
json.dump({"log": log, "hash": h}, open(sys.argv[1] + "/ref.json", "w"))
print(len(log), "apdus")
