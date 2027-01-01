# CyberChef SOC for Linux

CyberChef with added tools for SOC analysts. Trial version, based on CyberChef 11.7.0. This branch holds only the installer; its code is in the branch `claude/installers`.

Paste this in a terminal:

```sh
wget -O CyberChef-SOC-linux.sh https://github.com/arvelgeo00/CyberChef-Enhanced-/raw/claude/download/CyberChef-SOC-linux.sh && sh CyberChef-SOC-linux.sh
```

It installs for the current user in `~/CyberChef-SOC`, without sudo, adds a shortcut and opens the tool. To remove it:

```sh
sh ~/CyberChef-SOC/uninstall.sh
```
