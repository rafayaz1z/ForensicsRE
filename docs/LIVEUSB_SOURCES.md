# Sources of the programs in the live ISO

The ISO is built from Debian 13 (trixie). This page names every Debian package in it with its exact version, the source it was made from and where that
source is. **Each build writes the same list for its own ISO** (`liveusb/build.sh`, `liveusb/source_list.py`): a text file next to the ISO, named like
the ISO with `.packages.txt`. That file counts for the ISO it belongs to. Whoever passes on the ISO passes on that file, too.

## The offer

```text
The live ISO contains programs of the Debian project. Many of them are under the GNU General Public License (GPL),
version 2 or 3, or the GNU Lesser General Public License (LGPL). They were not changed: they are the packages that Debian built.

You have the right to their complete source code:

1. Download it at no charge from the Debian snapshot archive. The list names the exact source version and its link.
2. Or ask for it. This written offer is valid for at least three years from the day you received the ISO, and for as long as
   ForensicsRE offers this ISO or support for it. Anybody who has the ISO or this text may use it: write to the address in SECURITY.md
   (in the ISO: /opt/forensicsre/SECURITY.md) and name the ISO. You get the complete corresponding source code of the GPL and LGPL
   programs in it, by download or on a usual data medium, for no more than the cost of copying and sending it.

ForensicsRE itself is under the Apache License 2.0; its source is the ISO's folder /opt/forensicsre. In the running live system the licence
of each package stands in /usr/share/doc/PACKAGE/copyright and the texts of the GPL and LGPL in /usr/share/common-licenses; the licences of
the boot loader packages stand in debian/copyright of their sources. The programs come without any warranty.
```

This is not legal advice. The offer is a promise of the person who publishes the ISO: keep the sources for as long as it is valid.

## Where the sources are

- **Exact versions, permanent:** snapshot.debian.org, the links below. Each page lists the source files (`.dsc`, `.orig.tar.*`, `.debian.tar.*`).
- **While Debian still carries the version:** the normal mirrors, with `deb-src http://deb.debian.org/debian trixie main` (and
  `deb-src http://security.debian.org/ trixie-security main`) in the package sources: `apt-get source --download-only SOURCE=VERSION`.
- The signed boot loaders and the signed kernel are made from two sources each: the signed package and the program itself (`shim`, `grub2`, `linux`).
  Both are listed. "Built with it" means that parts of that source are inside the program.

## The list

Taken from the ISO built on 2026-12-24 from tag `v1.0` (kernel 6.12.122, Debian 13.8). All links answered on that day.

## Sources (187)

| Source | Version | Used for | Source files |
|---|---|---|---|
| acl | 2.3.2-2 | libacl1 | [link](https://snapshot.debian.org/package/acl/2.3.2-2/) |
| adduser | 3.152 | adduser | [link](https://snapshot.debian.org/package/adduser/3.152/) |
| apparmor | 4.1.0-1 | libapparmor1 | [link](https://snapshot.debian.org/package/apparmor/4.1.0-1/) |
| apt | 3.0.4 | apt, apt-utils, libapt-pkg7.0 | [link](https://snapshot.debian.org/package/apt/3.0.4/) |
| attr | 1:2.5.2-3 | libattr1 | [link](https://snapshot.debian.org/package/attr/1%3A2.5.2-3/) |
| audit | 1:4.0.2-2+deb13u1 | libaudit-common, libaudit1 | [link](https://snapshot.debian.org/package/audit/1%3A4.0.2-2%2Bdeb13u1/) |
| base-files | 13.8+deb13u8 | base-files | [link](https://snapshot.debian.org/package/base-files/13.8%2Bdeb13u8/) |
| base-passwd | 3.6.7 | base-passwd | [link](https://snapshot.debian.org/package/base-passwd/3.6.7/) |
| bash | 5.2.37-2 | bash | [link](https://snapshot.debian.org/package/bash/5.2.37-2/) |
| busybox | 1:1.37.0-6 | busybox | [link](https://snapshot.debian.org/package/busybox/1%3A1.37.0-6/) |
| bzip2 | 1.0.8-6 | libbz2-1.0 | [link](https://snapshot.debian.org/package/bzip2/1.0.8-6/) |
| cdebconf | 0.280 | libdebconfclient0 | [link](https://snapshot.debian.org/package/cdebconf/0.280/) |
| coreutils | 9.7-3 | coreutils | [link](https://snapshot.debian.org/package/coreutils/9.7-3/) |
| cpio | 2.15+dfsg-2 | cpio | [link](https://snapshot.debian.org/package/cpio/2.15%2Bdfsg-2/) |
| cron | 3.0pl1-197 | cron, cron-daemon-common | [link](https://snapshot.debian.org/package/cron/3.0pl1-197/) |
| dash | 0.5.12-12 | dash | [link](https://snapshot.debian.org/package/dash/0.5.12-12/) |
| db5.3 | 5.3.28+dfsg2-9 | libdb5.3t64 | [link](https://snapshot.debian.org/package/db5.3/5.3.28%2Bdfsg2-9/) |
| debconf | 1.5.91 | debconf, debconf-i18n | [link](https://snapshot.debian.org/package/debconf/1.5.91/) |
| debian-archive-keyring | 2025.1 | debian-archive-keyring | [link](https://snapshot.debian.org/package/debian-archive-keyring/2025.1/) |
| debianutils | 5.23.2 | debianutils | [link](https://snapshot.debian.org/package/debianutils/5.23.2/) |
| dhcpcd | 1:10.1.0-11+deb13u5 | dhcpcd-base | [link](https://snapshot.debian.org/package/dhcpcd/1%3A10.1.0-11%2Bdeb13u5/) |
| diffutils | 1:3.10-4 | diffutils | [link](https://snapshot.debian.org/package/diffutils/1%3A3.10-4/) |
| dmidecode | 3.6-2 | dmidecode | [link](https://snapshot.debian.org/package/dmidecode/3.6-2/) |
| dpkg | 1.22.22 | dpkg | [link](https://snapshot.debian.org/package/dpkg/1.22.22/) |
| dracut | 106-6 | dracut-install | [link](https://snapshot.debian.org/package/dracut/106-6/) |
| e2fsprogs | 1.47.2-3 | e2fsprogs, libcom-err2, libext2fs2t64, libss2, logsave | [link](https://snapshot.debian.org/package/e2fsprogs/1.47.2-3/) |
| elfutils | 0.192-4 | libelf1t64 | [link](https://snapshot.debian.org/package/elfutils/0.192-4/) |
| expat | 2.9.0-1~deb13u1 | libexpat1 | [link](https://snapshot.debian.org/package/expat/2.9.0-1~deb13u1/) |
| findutils | 4.10.0-3 | findutils | [link](https://snapshot.debian.org/package/findutils/4.10.0-3/) |
| gcc-14 | 14.2.0-19 | gcc-14-base, libgcc-s1, libstdc++6 | [link](https://snapshot.debian.org/package/gcc-14/14.2.0-19/) |
| glibc | 2.41-12+deb13u6 | libc-bin, libc6 | [link](https://snapshot.debian.org/package/glibc/2.41-12%2Bdeb13u6/) |
| gmp | 2:6.3.0+dfsg-3 | libgmp10 | [link](https://snapshot.debian.org/package/gmp/2%3A6.3.0%2Bdfsg-3/) |
| grep | 3.11-4 | grep | [link](https://snapshot.debian.org/package/grep/3.11-4/) |
| grub-efi-amd64-signed | 1+2.12+9+deb13u4 | grub-efi-amd64-signed | [link](https://snapshot.debian.org/package/grub-efi-amd64-signed/1%2B2.12%2B9%2Bdeb13u4/) |
| grub2 | 2.12-9+deb13u4 | grub-common, grub-efi-amd64-bin, grub-efi-amd64-signed (built with it), grub-efi-amd64-unsigned | [link](https://snapshot.debian.org/package/grub2/2.12-9%2Bdeb13u4/) |
| gzip | 1.13-1+deb13u1 | gzip | [link](https://snapshot.debian.org/package/gzip/1.13-1%2Bdeb13u1/) |
| hdparm | 9.65+ds-1.1 | hdparm | [link](https://snapshot.debian.org/package/hdparm/9.65%2Bds-1.1/) |
| hostname | 3.25 | hostname | [link](https://snapshot.debian.org/package/hostname/3.25/) |
| ifupdown | 0.8.44+deb13u1 | ifupdown | [link](https://snapshot.debian.org/package/ifupdown/0.8.44%2Bdeb13u1/) |
| init-system-helpers | 1.69~deb13u1 | init, init-system-helpers | [link](https://snapshot.debian.org/package/init-system-helpers/1.69~deb13u1/) |
| initramfs-tools | 0.148.4 | initramfs-tools, initramfs-tools-bin, initramfs-tools-core | [link](https://snapshot.debian.org/package/initramfs-tools/0.148.4/) |
| iproute2 | 6.15.0-1 | iproute2 | [link](https://snapshot.debian.org/package/iproute2/6.15.0-1/) |
| iptables | 1.8.11-2 | libxtables12 | [link](https://snapshot.debian.org/package/iptables/1.8.11-2/) |
| iputils | 3:20240905-3 | iputils-ping | [link](https://snapshot.debian.org/package/iputils/3%3A20240905-3/) |
| jansson | 2.14-2 | libjansson4 | [link](https://snapshot.debian.org/package/jansson/2.14-2/) |
| kbd | 2.7.1-2 | kbd | [link](https://snapshot.debian.org/package/kbd/2.7.1-2/) |
| keyutils | 1.6.3-6 | libkeyutils1 | [link](https://snapshot.debian.org/package/keyutils/1.6.3-6/) |
| klibc | 2.0.14-1 | klibc-utils, libklibc | [link](https://snapshot.debian.org/package/klibc/2.0.14-1/) |
| kmod | 34.2-2 | kmod, libkmod2 | [link](https://snapshot.debian.org/package/kmod/34.2-2/) |
| krb5 | 1.21.3-5+deb13u2 | libgssapi-krb5-2, libk5crypto3, libkrb5-3, libkrb5support0 | [link](https://snapshot.debian.org/package/krb5/1.21.3-5%2Bdeb13u2/) |
| less | 668-1 | less | [link](https://snapshot.debian.org/package/less/668-1/) |
| libbpf | 1.5.0-3 | libbpf1 | [link](https://snapshot.debian.org/package/libbpf/1.5.0-3/) |
| libbsd | 0.12.2-2 | libbsd0 | [link](https://snapshot.debian.org/package/libbsd/0.12.2-2/) |
| libcap-ng | 0.8.5-4 | libcap-ng0 | [link](https://snapshot.debian.org/package/libcap-ng/0.8.5-4/) |
| libcap2 | 1:2.75-10+deb13u1 | libcap2, libcap2-bin | [link](https://snapshot.debian.org/package/libcap2/1%3A2.75-10%2Bdeb13u1/) |
| libedit | 3.1-20250104-1 | libedit2 | [link](https://snapshot.debian.org/package/libedit/3.1-20250104-1/) |
| libffi | 3.4.8-2 | libffi8 | [link](https://snapshot.debian.org/package/libffi/3.4.8-2/) |
| libidn2 | 2.3.8-2 | libidn2-0 | [link](https://snapshot.debian.org/package/libidn2/2.3.8-2/) |
| liblocale-gettext-perl | 1.07-7 | liblocale-gettext-perl | [link](https://snapshot.debian.org/package/liblocale-gettext-perl/1.07-7/) |
| libmd | 1.1.0-2 | libmd0 | [link](https://snapshot.debian.org/package/libmd/1.1.0-2/) |
| libmnl | 1.0.5-3 | libmnl0 | [link](https://snapshot.debian.org/package/libmnl/1.0.5-3/) |
| libnftnl | 1.2.9-1 | libnftnl11 | [link](https://snapshot.debian.org/package/libnftnl/1.2.9-1/) |
| libseccomp | 2.6.0-2 | libseccomp2 | [link](https://snapshot.debian.org/package/libseccomp/2.6.0-2/) |
| libselinux | 3.8.1-1 | libselinux1 | [link](https://snapshot.debian.org/package/libselinux/3.8.1-1/) |
| libsemanage | 3.8.1-1 | libsemanage-common, libsemanage2 | [link](https://snapshot.debian.org/package/libsemanage/3.8.1-1/) |
| libsepol | 3.8.1-1 | libsepol2 | [link](https://snapshot.debian.org/package/libsepol/3.8.1-1/) |
| libtext-charwidth-perl | 0.04-11 | libtext-charwidth-perl | [link](https://snapshot.debian.org/package/libtext-charwidth-perl/0.04-11/) |
| libtext-iconv-perl | 1.7-8 | libtext-iconv-perl | [link](https://snapshot.debian.org/package/libtext-iconv-perl/1.7-8/) |
| libtext-wrapi18n-perl | 0.06-10 | libtext-wrapi18n-perl | [link](https://snapshot.debian.org/package/libtext-wrapi18n-perl/0.06-10/) |
| libtirpc | 1.3.6+ds-1 | libtirpc-common, libtirpc3t64 | [link](https://snapshot.debian.org/package/libtirpc/1.3.6%2Bds-1/) |
| libunistring | 1.3-2 | libunistring5 | [link](https://snapshot.debian.org/package/libunistring/1.3-2/) |
| libxcrypt | 1:4.4.38-1 | libcrypt1 | [link](https://snapshot.debian.org/package/libxcrypt/1%3A4.4.38-1/) |
| libzstd | 1.5.7+dfsg-1+deb13u1 | libzstd1 | [link](https://snapshot.debian.org/package/libzstd/1.5.7%2Bdfsg-1%2Bdeb13u1/) |
| linux | 6.12.122-1 | linux-image-6.12.122+deb13-amd64 (built with it) | [link](https://snapshot.debian.org/package/linux/6.12.122-1/) |
| linux-base | 4.12.1 | linux-base, linux-sysctl-defaults | [link](https://snapshot.debian.org/package/linux-base/4.12.1/) |
| linux-signed-amd64 | 6.12.122+1 | linux-image-6.12.122+deb13-amd64, linux-image-amd64 | [link](https://snapshot.debian.org/package/linux-signed-amd64/6.12.122%2B1/) |
| live-boot | 1:20250815~deb13u1 | live-boot, live-boot-initramfs-tools | [link](https://snapshot.debian.org/package/live-boot/1%3A20250815~deb13u1/) |
| live-build | 1:20250505+deb13u1 | live-build | [link](https://snapshot.debian.org/package/live-build/1%3A20250505%2Bdeb13u1/) |
| live-config | 11.0.5 | live-config, live-config-systemd | [link](https://snapshot.debian.org/package/live-config/11.0.5/) |
| logrotate | 3.22.0-1 | logrotate | [link](https://snapshot.debian.org/package/logrotate/3.22.0-1/) |
| lz4 | 1.10.0-4 | liblz4-1 | [link](https://snapshot.debian.org/package/lz4/1.10.0-4/) |
| lzo2 | 2.10-3 | grub-common (built with it) | [link](https://snapshot.debian.org/package/lzo2/2.10-3/) |
| mawk | 1.3.4.20250131-1 | mawk | [link](https://snapshot.debian.org/package/mawk/1.3.4.20250131-1/) |
| media-types | 13.0.0 | media-types | [link](https://snapshot.debian.org/package/media-types/13.0.0/) |
| nano | 8.4-1+deb13u1 | nano | [link](https://snapshot.debian.org/package/nano/8.4-1%2Bdeb13u1/) |
| ncurses | 6.5+20250216-2 | libncursesw6, libtinfo6, ncurses-base, ncurses-bin | [link](https://snapshot.debian.org/package/ncurses/6.5%2B20250216-2/) |
| netbase | 6.5 | netbase | [link](https://snapshot.debian.org/package/netbase/6.5/) |
| nettle | 3.10.1-1 | libhogweed6t64, libnettle8t64 | [link](https://snapshot.debian.org/package/nettle/3.10.1-1/) |
| newt | 0.52.25-1 | libnewt0.52, whiptail | [link](https://snapshot.debian.org/package/newt/0.52.25-1/) |
| nftables | 1.1.3-1 | libnftables1, nftables | [link](https://snapshot.debian.org/package/nftables/1.1.3-1/) |
| openssl | 3.5.10-1~deb13u1 | libssl3t64, openssl-provider-legacy | [link](https://snapshot.debian.org/package/openssl/3.5.10-1~deb13u1/) |
| pam | 1.7.0-5 | libpam-modules, libpam-modules-bin, libpam-runtime, libpam0g | [link](https://snapshot.debian.org/package/pam/1.7.0-5/) |
| pcre2 | 10.46-1~deb13u3 | libpcre2-8-0 | [link](https://snapshot.debian.org/package/pcre2/10.46-1~deb13u3/) |
| perl | 5.40.1-6+deb13u1 | perl-base | [link](https://snapshot.debian.org/package/perl/5.40.1-6%2Bdeb13u1/) |
| popt | 1.19+dfsg-2 | libpopt0 | [link](https://snapshot.debian.org/package/popt/1.19%2Bdfsg-2/) |
| procps | 2:4.0.4-9 | libproc2-0, procps | [link](https://snapshot.debian.org/package/procps/2%3A4.0.4-9/) |
| pv | 1.9.31-1 | pv | [link](https://snapshot.debian.org/package/pv/1.9.31-1/) |
| python3-defaults | 3.13.5-1 | libpython3-stdlib, python3, python3-minimal | [link](https://snapshot.debian.org/package/python3-defaults/3.13.5-1/) |
| python3.13 | 3.13.5-2+deb13u5 | libpython3.13-minimal, libpython3.13-stdlib, python3.13, python3.13-minimal | [link](https://snapshot.debian.org/package/python3.13/3.13.5-2%2Bdeb13u5/) |
| readline | 8.2-6 | libreadline8t64, readline-common | [link](https://snapshot.debian.org/package/readline/8.2-6/) |
| rust-aho-corasick | 1.1.3-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-aho-corasick/1.1.3-1/) |
| rust-anstream | 0.6.15-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-anstream/0.6.15-1/) |
| rust-anstyle | 1.0.8-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-anstyle/1.0.8-1/) |
| rust-anstyle-parse | 0.2.1-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-anstyle-parse/0.2.1-1/) |
| rust-anstyle-query | 1.0.0-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-anstyle-query/1.0.0-1/) |
| rust-anyhow | 1.0.95-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-anyhow/1.0.95-1/) |
| rust-argon2 | 0.5.3-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-argon2/0.5.3-1/) |
| rust-base64 | 0.22.1-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-base64/0.22.1-1/) |
| rust-base64ct | 1.6.0-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-base64ct/1.6.0-1/) |
| rust-bitflags | 2.8.0-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-bitflags/2.8.0-1/) |
| rust-blake2 | 0.10.6-3 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-blake2/0.10.6-3/) |
| rust-block-buffer | 0.10.4-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-block-buffer/0.10.4-1/) |
| rust-buffered-reader | 1.3.1-2 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-buffered-reader/1.3.1-2/) |
| rust-cfg-if | 1.0.0-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-cfg-if/1.0.0-1/) |
| rust-chrono | 0.4.39-2 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-chrono/0.4.39-2/) |
| rust-clap | 4.5.23-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-clap/4.5.23-1/) |
| rust-clap-builder | 4.5.23-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-clap-builder/4.5.23-1/) |
| rust-clap-lex | 0.7.4-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-clap-lex/0.7.4-1/) |
| rust-colorchoice | 1.0.0-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-colorchoice/1.0.0-1/) |
| rust-cpufeatures | 0.2.16-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-cpufeatures/0.2.16-1/) |
| rust-crypto-common | 0.1.6-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-crypto-common/0.1.6-1/) |
| rust-digest | 0.10.7-2 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-digest/0.10.7-2/) |
| rust-dyn-clone | 1.0.16-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-dyn-clone/1.0.16-1/) |
| rust-generic-array | 0.14.7-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-generic-array/0.14.7-1/) |
| rust-getrandom | 0.2.15-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-getrandom/0.2.15-1/) |
| rust-iana-time-zone | 0.1.63-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-iana-time-zone/0.1.63-1/) |
| rust-idna | 1.0.3-2 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-idna/1.0.3-2/) |
| rust-idna-adapter | 1.1.0-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-idna-adapter/1.1.0-1/) |
| rust-idna-mapping | 1.0.0-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-idna-mapping/1.0.0-1/) |
| rust-lalrpop-util | 0.20.0-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-lalrpop-util/0.20.0-1/) |
| rust-lazy-static | 1.5.0-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-lazy-static/1.5.0-1/) |
| rust-libc | 0.2.169-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-libc/0.2.169-1/) |
| rust-linux-raw-sys | 0.4.14-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-linux-raw-sys/0.4.14-1/) |
| rust-memchr | 2.7.4-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-memchr/2.7.4-1/) |
| rust-memsec | 0.7.0-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-memsec/0.7.0-1/) |
| rust-nettle | 7.3.0-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-nettle/7.3.0-1/) |
| rust-nettle-sys | 2.3.1-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-nettle-sys/2.3.1-1/) |
| rust-num-traits | 0.2.19-2 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-num-traits/0.2.19-2/) |
| rust-password-hash | 0.5.0-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-password-hash/0.5.0-1/) |
| rust-rand-core | 0.6.4-2 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-rand-core/0.6.4-2/) |
| rust-regex | 1.11.1-2 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-regex/1.11.1-2/) |
| rust-regex-automata | 0.4.9-2 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-regex-automata/0.4.9-2/) |
| rust-regex-syntax | 0.8.5-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-regex-syntax/0.8.5-1/) |
| rust-rustix | 0.38.37-4 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-rustix/0.38.37-4/) |
| rust-sequoia-openpgp | 2.0.0-2+deb13u1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-sequoia-openpgp/2.0.0-2%2Bdeb13u1/) |
| rust-sequoia-policy-config | 0.8.0-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-sequoia-policy-config/0.8.0-1/) |
| rust-sequoia-sqv | 1.3.0-3 | sqv | [link](https://snapshot.debian.org/package/rust-sequoia-sqv/1.3.0-3/) |
| rust-serde | 1.0.217-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-serde/1.0.217-1/) |
| rust-sha1collisiondetection | 0.3.2-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-sha1collisiondetection/0.3.2-1/) |
| rust-smallvec | 1.13.2-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-smallvec/1.13.2-1/) |
| rust-strsim-0.10 | 0.10.0-4 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-strsim-0.10/0.10.0-4/) |
| rust-subtle | 2.6.1-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-subtle/2.6.1-1/) |
| rust-terminal-size | 0.4.1-2 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-terminal-size/0.4.1-2/) |
| rust-thiserror | 2.0.11-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-thiserror/2.0.11-1/) |
| rust-thiserror-1 | 1.0.69-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-thiserror-1/1.0.69-1/) |
| rust-tinyvec | 1.6.0-2 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-tinyvec/1.6.0-2/) |
| rust-tinyvec-macros | 0.1.0-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-tinyvec-macros/0.1.0-1/) |
| rust-toml-0.5 | 0.5.11-4 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-toml-0.5/0.5.11-4/) |
| rust-typenum | 1.17.0-3 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-typenum/1.17.0-3/) |
| rust-unicode-bidi | 0.3.17-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-unicode-bidi/0.3.17-1/) |
| rust-unicode-joining-type | 1.0.0-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-unicode-joining-type/1.0.0-1/) |
| rust-unicode-normalization | 0.1.24-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-unicode-normalization/0.1.24-1/) |
| rust-utf8-iter | 1.0.4-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-utf8-iter/1.0.4-1/) |
| rust-utf8parse | 0.2.1-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-utf8parse/0.2.1-1/) |
| rust-xxhash-rust | 0.8.15-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rust-xxhash-rust/0.8.15-1/) |
| rustc | 1.85.0+dfsg3-1 | sqv (built with it) | [link](https://snapshot.debian.org/package/rustc/1.85.0%2Bdfsg3-1/) |
| sed | 4.9-2+deb13u1 | sed | [link](https://snapshot.debian.org/package/sed/4.9-2%2Bdeb13u1/) |
| sensible-utils | 0.0.25 | sensible-utils | [link](https://snapshot.debian.org/package/sensible-utils/0.0.25/) |
| shadow | 1:4.17.5-0+deb13u1 | login.defs, passwd | [link](https://snapshot.debian.org/package/shadow/1%3A4.17.5-0%2Bdeb13u1/) |
| shim | 16.1-2~deb13u1 | shim-helpers-amd64-signed (built with it), shim-signed (built with it), shim-unsigned | [link](https://snapshot.debian.org/package/shim/16.1-2~deb13u1/) |
| shim-helpers-amd64-signed | 1+16.1+2~deb13u1 | shim-helpers-amd64-signed | [link](https://snapshot.debian.org/package/shim-helpers-amd64-signed/1%2B16.1%2B2~deb13u1/) |
| shim-signed | 1.51~1+deb13u1 | shim-signed | [link](https://snapshot.debian.org/package/shim-signed/1.51~1%2Bdeb13u1/) |
| slang2 | 2.3.3-5 | libslang2 | [link](https://snapshot.debian.org/package/slang2/2.3.3-5/) |
| sqlite3 | 3.46.1-7+deb13u2 | libsqlite3-0 | [link](https://snapshot.debian.org/package/sqlite3/3.46.1-7%2Bdeb13u2/) |
| sudo | 1.9.16p2-3+deb13u9 | sudo | [link](https://snapshot.debian.org/package/sudo/1.9.16p2-3%2Bdeb13u9/) |
| syslinux | 3:6.04~git20190206.bf6db5b4+dfsg1-3.1 | isolinux, syslinux-common | [link](https://snapshot.debian.org/package/syslinux/3%3A6.04~git20190206.bf6db5b4%2Bdfsg1-3.1/) |
| systemd | 257.13-1~deb13u1 | libsystemd-shared, libsystemd0, libudev1, systemd, systemd-sysv, udev | [link](https://snapshot.debian.org/package/systemd/257.13-1~deb13u1/) |
| sysvinit | 3.14-4 | sysvinit-utils | [link](https://snapshot.debian.org/package/sysvinit/3.14-4/) |
| tar | 1.35+dfsg-3.1 | tar | [link](https://snapshot.debian.org/package/tar/1.35%2Bdfsg-3.1/) |
| tzdata | 2026f-0+deb13u1 | tzdata | [link](https://snapshot.debian.org/package/tzdata/2026f-0%2Bdeb13u1/) |
| unicode-data | 15.1.0-1 | libslang2 (built with it) | [link](https://snapshot.debian.org/package/unicode-data/15.1.0-1/) |
| user-setup | 1.107 | user-setup | [link](https://snapshot.debian.org/package/user-setup/1.107/) |
| util-linux | 2.41.5-0+deb13u1 | bsdutils, fdisk, libblkid1, libfdisk1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux | [link](https://snapshot.debian.org/package/util-linux/2.41.5-0%2Bdeb13u1/) |
| vim | 2:9.1.1230-2+deb13u2 | vim-common, vim-tiny | [link](https://snapshot.debian.org/package/vim/2%3A9.1.1230-2%2Bdeb13u2/) |
| xxhash | 0.8.3-2 | libxxhash0 | [link](https://snapshot.debian.org/package/xxhash/0.8.3-2/) |
| xz-utils | 5.8.1-1+deb13u2 | liblzma5 | [link](https://snapshot.debian.org/package/xz-utils/5.8.1-1%2Bdeb13u2/) |
| zlib | 1:1.3.dfsg+really1.3.1-1+deb13u1 | zlib1g | [link](https://snapshot.debian.org/package/zlib/1%3A1.3.dfsg%2Breally1.3.1-1%2Bdeb13u1/) |

## Packages in the live system (173)

| Package | Version | Source | Source version |
|---|---|---|---|
| adduser | 3.152 | adduser | 3.152 |
| apt | 3.0.4 | apt | 3.0.4 |
| apt-utils | 3.0.4 | apt | 3.0.4 |
| base-files | 13.8+deb13u8 | base-files | 13.8+deb13u8 |
| base-passwd | 3.6.7 | base-passwd | 3.6.7 |
| bash | 5.2.37-2+b10 | bash | 5.2.37-2 |
| bsdutils | 1:2.41.5-0+deb13u1 | util-linux | 2.41.5-0+deb13u1 |
| busybox | 1:1.37.0-6+b9 | busybox | 1:1.37.0-6 |
| coreutils | 9.7-3 | coreutils | 9.7-3 |
| cpio | 2.15+dfsg-2 | cpio | 2.15+dfsg-2 |
| cron | 3.0pl1-197 | cron | 3.0pl1-197 |
| cron-daemon-common | 3.0pl1-197 | cron | 3.0pl1-197 |
| dash | 0.5.12-12 | dash | 0.5.12-12 |
| debconf | 1.5.91 | debconf | 1.5.91 |
| debconf-i18n | 1.5.91 | debconf | 1.5.91 |
| debian-archive-keyring | 2025.1 | debian-archive-keyring | 2025.1 |
| debianutils | 5.23.2 | debianutils | 5.23.2 |
| dhcpcd-base | 1:10.1.0-11+deb13u5 | dhcpcd | 1:10.1.0-11+deb13u5 |
| diffutils | 1:3.10-4 | diffutils | 1:3.10-4 |
| dmidecode | 3.6-2 | dmidecode | 3.6-2 |
| dpkg | 1.22.22 | dpkg | 1.22.22 |
| dracut-install | 106-6 | dracut | 106-6 |
| e2fsprogs | 1.47.2-3+b12 | e2fsprogs | 1.47.2-3 |
| fdisk | 2.41.5-0+deb13u1 | util-linux | 2.41.5-0+deb13u1 |
| findutils | 4.10.0-3 | findutils | 4.10.0-3 |
| gcc-14-base | 14.2.0-19 | gcc-14 | 14.2.0-19 |
| grep | 3.11-4 | grep | 3.11-4 |
| gzip | 1.13-1+deb13u1 | gzip | 1.13-1+deb13u1 |
| hdparm | 9.65+ds-1.1 | hdparm | 9.65+ds-1.1 |
| hostname | 3.25 | hostname | 3.25 |
| ifupdown | 0.8.44+deb13u1 | ifupdown | 0.8.44+deb13u1 |
| init | 1.69~deb13u1 | init-system-helpers | 1.69~deb13u1 |
| init-system-helpers | 1.69~deb13u1 | init-system-helpers | 1.69~deb13u1 |
| initramfs-tools | 0.148.4 | initramfs-tools | 0.148.4 |
| initramfs-tools-bin | 0.148.4 | initramfs-tools | 0.148.4 |
| initramfs-tools-core | 0.148.4 | initramfs-tools | 0.148.4 |
| iproute2 | 6.15.0-1 | iproute2 | 6.15.0-1 |
| iputils-ping | 3:20240905-3 | iputils | 3:20240905-3 |
| kbd | 2.7.1-2 | kbd | 2.7.1-2 |
| klibc-utils | 2.0.14-1 | klibc | 2.0.14-1 |
| kmod | 34.2-2 | kmod | 34.2-2 |
| less | 668-1 | less | 668-1 |
| libacl1 | 2.3.2-2+b1 | acl | 2.3.2-2 |
| libapparmor1 | 4.1.0-1 | apparmor | 4.1.0-1 |
| libapt-pkg7.0 | 3.0.4 | apt | 3.0.4 |
| libattr1 | 1:2.5.2-3 | attr | 1:2.5.2-3 |
| libaudit-common | 1:4.0.2-2+deb13u1 | audit | 1:4.0.2-2+deb13u1 |
| libaudit1 | 1:4.0.2-2+deb13u1 | audit | 1:4.0.2-2+deb13u1 |
| libblkid1 | 2.41.5-0+deb13u1 | util-linux | 2.41.5-0+deb13u1 |
| libbpf1 | 1:1.5.0-3 | libbpf | 1.5.0-3 |
| libbsd0 | 0.12.2-2 | libbsd | 0.12.2-2 |
| libbz2-1.0 | 1.0.8-6 | bzip2 | 1.0.8-6 |
| libc-bin | 2.41-12+deb13u6 | glibc | 2.41-12+deb13u6 |
| libc6 | 2.41-12+deb13u6 | glibc | 2.41-12+deb13u6 |
| libcap-ng0 | 0.8.5-4+b1 | libcap-ng | 0.8.5-4 |
| libcap2 | 1:2.75-10+deb13u1+b3 | libcap2 | 1:2.75-10+deb13u1 |
| libcap2-bin | 1:2.75-10+deb13u1+b3 | libcap2 | 1:2.75-10+deb13u1 |
| libcom-err2 | 1.47.2-3+b12 | e2fsprogs | 1.47.2-3 |
| libcrypt1 | 1:4.4.38-1 | libxcrypt | 1:4.4.38-1 |
| libdb5.3t64 | 5.3.28+dfsg2-9 | db5.3 | 5.3.28+dfsg2-9 |
| libdebconfclient0 | 0.280 | cdebconf | 0.280 |
| libedit2 | 3.1-20250104-1 | libedit | 3.1-20250104-1 |
| libelf1t64 | 0.192-4 | elfutils | 0.192-4 |
| libexpat1 | 2.9.0-1~deb13u1 | expat | 2.9.0-1~deb13u1 |
| libext2fs2t64 | 1.47.2-3+b12 | e2fsprogs | 1.47.2-3 |
| libfdisk1 | 2.41.5-0+deb13u1 | util-linux | 2.41.5-0+deb13u1 |
| libffi8 | 3.4.8-2 | libffi | 3.4.8-2 |
| libgcc-s1 | 14.2.0-19 | gcc-14 | 14.2.0-19 |
| libgmp10 | 2:6.3.0+dfsg-3 | gmp | 2:6.3.0+dfsg-3 |
| libgssapi-krb5-2 | 1.21.3-5+deb13u2 | krb5 | 1.21.3-5+deb13u2 |
| libhogweed6t64 | 3.10.1-1 | nettle | 3.10.1-1 |
| libidn2-0 | 2.3.8-2 | libidn2 | 2.3.8-2 |
| libjansson4 | 2.14-2+b3 | jansson | 2.14-2 |
| libk5crypto3 | 1.21.3-5+deb13u2 | krb5 | 1.21.3-5+deb13u2 |
| libkeyutils1 | 1.6.3-6 | keyutils | 1.6.3-6 |
| libklibc | 2.0.14-1 | klibc | 2.0.14-1 |
| libkmod2 | 34.2-2 | kmod | 34.2-2 |
| libkrb5-3 | 1.21.3-5+deb13u2 | krb5 | 1.21.3-5+deb13u2 |
| libkrb5support0 | 1.21.3-5+deb13u2 | krb5 | 1.21.3-5+deb13u2 |
| liblastlog2-2 | 2.41.5-0+deb13u1 | util-linux | 2.41.5-0+deb13u1 |
| liblocale-gettext-perl | 1.07-7+b1 | liblocale-gettext-perl | 1.07-7 |
| liblz4-1 | 1.10.0-4 | lz4 | 1.10.0-4 |
| liblzma5 | 5.8.1-1+deb13u2 | xz-utils | 5.8.1-1+deb13u2 |
| libmd0 | 1.1.0-2+b1 | libmd | 1.1.0-2 |
| libmnl0 | 1.0.5-3 | libmnl | 1.0.5-3 |
| libmount1 | 2.41.5-0+deb13u1 | util-linux | 2.41.5-0+deb13u1 |
| libncursesw6 | 6.5+20250216-2 | ncurses | 6.5+20250216-2 |
| libnettle8t64 | 3.10.1-1 | nettle | 3.10.1-1 |
| libnewt0.52 | 0.52.25-1 | newt | 0.52.25-1 |
| libnftables1 | 1.1.3-1 | nftables | 1.1.3-1 |
| libnftnl11 | 1.2.9-1 | libnftnl | 1.2.9-1 |
| libpam-modules | 1.7.0-5 | pam | 1.7.0-5 |
| libpam-modules-bin | 1.7.0-5 | pam | 1.7.0-5 |
| libpam-runtime | 1.7.0-5 | pam | 1.7.0-5 |
| libpam0g | 1.7.0-5 | pam | 1.7.0-5 |
| libpcre2-8-0 | 10.46-1~deb13u3 | pcre2 | 10.46-1~deb13u3 |
| libpopt0 | 1.19+dfsg-2 | popt | 1.19+dfsg-2 |
| libproc2-0 | 2:4.0.4-9 | procps | 2:4.0.4-9 |
| libpython3-stdlib | 3.13.5-1 | python3-defaults | 3.13.5-1 |
| libpython3.13-minimal | 3.13.5-2+deb13u5 | python3.13 | 3.13.5-2+deb13u5 |
| libpython3.13-stdlib | 3.13.5-2+deb13u5 | python3.13 | 3.13.5-2+deb13u5 |
| libreadline8t64 | 8.2-6 | readline | 8.2-6 |
| libseccomp2 | 2.6.0-2 | libseccomp | 2.6.0-2 |
| libselinux1 | 3.8.1-1 | libselinux | 3.8.1-1 |
| libsemanage-common | 3.8.1-1 | libsemanage | 3.8.1-1 |
| libsemanage2 | 3.8.1-1 | libsemanage | 3.8.1-1 |
| libsepol2 | 3.8.1-1 | libsepol | 3.8.1-1 |
| libslang2 | 2.3.3-5+b2 | slang2 | 2.3.3-5 |
| libsmartcols1 | 2.41.5-0+deb13u1 | util-linux | 2.41.5-0+deb13u1 |
| libsqlite3-0 | 3.46.1-7+deb13u2 | sqlite3 | 3.46.1-7+deb13u2 |
| libss2 | 1.47.2-3+b12 | e2fsprogs | 1.47.2-3 |
| libssl3t64 | 3.5.10-1~deb13u1 | openssl | 3.5.10-1~deb13u1 |
| libstdc++6 | 14.2.0-19 | gcc-14 | 14.2.0-19 |
| libsystemd-shared | 257.13-1~deb13u1 | systemd | 257.13-1~deb13u1 |
| libsystemd0 | 257.13-1~deb13u1 | systemd | 257.13-1~deb13u1 |
| libtext-charwidth-perl | 0.04-11+b4 | libtext-charwidth-perl | 0.04-11 |
| libtext-iconv-perl | 1.7-8+b4 | libtext-iconv-perl | 1.7-8 |
| libtext-wrapi18n-perl | 0.06-10 | libtext-wrapi18n-perl | 0.06-10 |
| libtinfo6 | 6.5+20250216-2 | ncurses | 6.5+20250216-2 |
| libtirpc-common | 1.3.6+ds-1 | libtirpc | 1.3.6+ds-1 |
| libtirpc3t64 | 1.3.6+ds-1 | libtirpc | 1.3.6+ds-1 |
| libudev1 | 257.13-1~deb13u1 | systemd | 257.13-1~deb13u1 |
| libunistring5 | 1.3-2 | libunistring | 1.3-2 |
| libuuid1 | 2.41.5-0+deb13u1 | util-linux | 2.41.5-0+deb13u1 |
| libxtables12 | 1.8.11-2 | iptables | 1.8.11-2 |
| libxxhash0 | 0.8.3-2 | xxhash | 0.8.3-2 |
| libzstd1 | 1.5.7+dfsg-1+deb13u1 | libzstd | 1.5.7+dfsg-1+deb13u1 |
| linux-base | 4.12.1 | linux-base | 4.12.1 |
| linux-image-6.12.122+deb13-amd64 | 6.12.122-1 | linux-signed-amd64 | 6.12.122+1 |
| linux-image-amd64 | 6.12.122-1 | linux-signed-amd64 | 6.12.122+1 |
| linux-sysctl-defaults | 4.12.1 | linux-base | 4.12.1 |
| live-boot | 1:20250815~deb13u1 | live-boot | 1:20250815~deb13u1 |
| live-boot-initramfs-tools | 1:20250815~deb13u1 | live-boot | 1:20250815~deb13u1 |
| live-config | 11.0.5 | live-config | 11.0.5 |
| live-config-systemd | 11.0.5 | live-config | 11.0.5 |
| login | 1:4.16.0-2+really2.41.5-0+deb13u1 | util-linux | 2.41.5-0+deb13u1 |
| login.defs | 1:4.17.5-0+deb13u1 | shadow | 1:4.17.5-0+deb13u1 |
| logrotate | 3.22.0-1 | logrotate | 3.22.0-1 |
| logsave | 1.47.2-3+b12 | e2fsprogs | 1.47.2-3 |
| mawk | 1.3.4.20250131-1 | mawk | 1.3.4.20250131-1 |
| media-types | 13.0.0 | media-types | 13.0.0 |
| mount | 2.41.5-0+deb13u1 | util-linux | 2.41.5-0+deb13u1 |
| nano | 8.4-1+deb13u1 | nano | 8.4-1+deb13u1 |
| ncurses-base | 6.5+20250216-2 | ncurses | 6.5+20250216-2 |
| ncurses-bin | 6.5+20250216-2 | ncurses | 6.5+20250216-2 |
| netbase | 6.5 | netbase | 6.5 |
| nftables | 1.1.3-1 | nftables | 1.1.3-1 |
| openssl-provider-legacy | 3.5.10-1~deb13u1 | openssl | 3.5.10-1~deb13u1 |
| passwd | 1:4.17.5-0+deb13u1 | shadow | 1:4.17.5-0+deb13u1 |
| perl-base | 5.40.1-6+deb13u1 | perl | 5.40.1-6+deb13u1 |
| procps | 2:4.0.4-9 | procps | 2:4.0.4-9 |
| pv | 1.9.31-1 | pv | 1.9.31-1 |
| python3 | 3.13.5-1 | python3-defaults | 3.13.5-1 |
| python3-minimal | 3.13.5-1 | python3-defaults | 3.13.5-1 |
| python3.13 | 3.13.5-2+deb13u5 | python3.13 | 3.13.5-2+deb13u5 |
| python3.13-minimal | 3.13.5-2+deb13u5 | python3.13 | 3.13.5-2+deb13u5 |
| readline-common | 8.2-6 | readline | 8.2-6 |
| sed | 4.9-2+deb13u1 | sed | 4.9-2+deb13u1 |
| sensible-utils | 0.0.25 | sensible-utils | 0.0.25 |
| sqv | 1.3.0-3+b2 | rust-sequoia-sqv | 1.3.0-3 |
| sudo | 1.9.16p2-3+deb13u9 | sudo | 1.9.16p2-3+deb13u9 |
| systemd | 257.13-1~deb13u1 | systemd | 257.13-1~deb13u1 |
| systemd-sysv | 257.13-1~deb13u1 | systemd | 257.13-1~deb13u1 |
| sysvinit-utils | 3.14-4 | sysvinit | 3.14-4 |
| tar | 1.35+dfsg-3.1 | tar | 1.35+dfsg-3.1 |
| tzdata | 2026f-0+deb13u1 | tzdata | 2026f-0+deb13u1 |
| udev | 257.13-1~deb13u1 | systemd | 257.13-1~deb13u1 |
| user-setup | 1.107 | user-setup | 1.107 |
| util-linux | 2.41.5-0+deb13u1 | util-linux | 2.41.5-0+deb13u1 |
| vim-common | 2:9.1.1230-2+deb13u2 | vim | 2:9.1.1230-2+deb13u2 |
| vim-tiny | 2:9.1.1230-2+deb13u2 | vim | 2:9.1.1230-2+deb13u2 |
| whiptail | 0.52.25-1 | newt | 0.52.25-1 |
| zlib1g | 1:1.3.dfsg+really1.3.1-1+deb13u1 | zlib | 1:1.3.dfsg+really1.3.1-1+deb13u1 |

## Boot loader packages, files copied into the ISO (10)

| Package | Version | Source | Source version |
|---|---|---|---|
| grub-common | 2.12-9+deb13u4 | grub2 | 2.12-9+deb13u4 |
| grub-efi-amd64-bin | 2.12-9+deb13u4 | grub2 | 2.12-9+deb13u4 |
| grub-efi-amd64-signed | 1+2.12+9+deb13u4 | grub-efi-amd64-signed | 1+2.12+9+deb13u4 |
| grub-efi-amd64-unsigned | 2.12-9+deb13u4 | grub2 | 2.12-9+deb13u4 |
| isolinux | 3:6.04~git20190206.bf6db5b4+dfsg1-3.1 | syslinux | 3:6.04~git20190206.bf6db5b4+dfsg1-3.1 |
| live-build | 1:20250505+deb13u1 | live-build | 1:20250505+deb13u1 |
| shim-helpers-amd64-signed | 1+16.1+2~deb13u1 | shim-helpers-amd64-signed | 1+16.1+2~deb13u1 |
| shim-signed | 1.51~1+deb13u1+16.1-2~deb13u1 | shim-signed | 1.51~1+deb13u1 |
| shim-unsigned | 16.1-2~deb13u1 | shim | 16.1-2~deb13u1 |
| syslinux-common | 3:6.04~git20190206.bf6db5b4+dfsg1-3.1 | syslinux | 3:6.04~git20190206.bf6db5b4+dfsg1-3.1 |
