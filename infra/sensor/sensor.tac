"""Starts only the OpenCanary services that the config enables.

OpenCanary's own start-up file also loads unused services and third-party plugins. This
one can only ever load the six below.
"""

from opencanary.config import config
from opencanary.logger import getLogger
from opencanary.modules.ftp import CanaryFTP
from opencanary.modules.http import CanaryHTTP
from opencanary.modules.mysql import CanaryMySQL
from opencanary.modules.redis import CanaryRedis
from opencanary.modules.ssh import CanarySSH
from opencanary.modules.telnet import Telnet
from twisted.application import service

logger = getLogger(config)
application = service.Application("aegis-decoy")

for module in (CanaryFTP, CanaryHTTP, CanaryMySQL, CanaryRedis, CanarySSH, Telnet):
    if config.moduleEnabled(module.NAME):
        services = module(config=config, logger=logger).getService()
        for item in services if isinstance(services, list) else [services]:
            item.setServiceParent(application)
