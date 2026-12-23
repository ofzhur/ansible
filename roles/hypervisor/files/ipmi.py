# Copyright (c) 2026 Oleg Zhurko <oleg@zhurko.de>
# MIT License (see LICENSE)

"""ipmi.py MACHINE ADDRESS USER PASSWORD-FILE: VirtualBMC's IPMI server for
one libvirt machine, without its daemon and its own configuration."""
import sys

from virtualbmc.vbmc import VirtualBMC

machine, address, user, path = sys.argv[1:]
with open(path) as f:
    password = f.read()
VirtualBMC(user, password, 623, address, machine, 'qemu:///system').listen()
