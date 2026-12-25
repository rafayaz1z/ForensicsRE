"""LAB ONLY (vx-17): a small SNMP version 3 agent made with pysnmp (a second, independent SNMP program), with users for the privacy
kinds that net-snmp does not have (3DES) or has only in special builds (Cisco's AES-192/256 with Reeder's longer keys).
    /tmp/vx17/venv/bin/python lab/pysnmp_agent.py PORT SECONDS
Users (password for signing and for encryption: "authpass123" / "privpass123"): des3sha, des3md5, aes192c, aes256c, aes192b, aes256b, aes128.
Listens on 127.0.0.1 only; answers GET for the system group; stops by itself after SECONDS."""
import asyncio
import sys

from pysnmp.carrier.asyncio.dgram import udp
from pysnmp.entity import config, engine
from pysnmp.entity.rfc3413 import cmdrsp, context
from pysnmp.proto.rfc1902 import OctetString

PORT, SECONDS = int(sys.argv[1]), float(sys.argv[2])
USERS = {"des3sha": (config.USM_AUTH_HMAC96_SHA, config.USM_PRIV_CBC168_3DES), "des3md5": (config.USM_AUTH_HMAC96_MD5, config.USM_PRIV_CBC168_3DES),
         "aes192c": (config.USM_AUTH_HMAC96_SHA, config.USM_PRIV_CFB192_AES), "aes256c": (config.USM_AUTH_HMAC96_SHA, config.USM_PRIV_CFB256_AES),
         "aes192b": (config.USM_AUTH_HMAC96_SHA, config.USM_PRIV_CFB192_AES_BLUMENTHAL), "aes256b": (config.USM_AUTH_HMAC96_SHA, config.USM_PRIV_CFB256_AES_BLUMENTHAL),
         "aes128": (config.USM_AUTH_HMAC96_SHA, config.USM_PRIV_CFB128_AES)}

async def main():
    snmp = engine.SnmpEngine(OctetString(hexValue="80001f8804767831372d74657374"))   # fixed engine id "vx17-test", no host name
    config.add_transport(snmp, udp.DOMAIN_NAME, udp.UdpTransport().open_server_mode(("127.0.0.1", PORT)))
    for name, (auth, priv) in USERS.items():
        config.add_v3_user(snmp, name, auth, "authpass123", priv, "privpass123")
        config.add_vacm_user(snmp, 3, name, "authPriv", (1, 3, 6, 1, 2, 1))
    cmdrsp.GetCommandResponder(snmp, context.SnmpContext(snmp))
    snmp.transport_dispatcher.job_started(1)
    print("ready", flush=True)
    await asyncio.sleep(SECONDS)
    snmp.close_dispatcher()

asyncio.run(main())
