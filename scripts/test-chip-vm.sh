#!/usr/bin/env bash
# The shipped program with systemd's own service and a chip (decision 2026-12-22
# (native lock), rule 2), in a throwaway virtual machine whose chip is a program (swtpm).
#
#   scripts/test-chip-vm.sh debian|arch <cordelia> <tests>
#
# <cordelia> is the program as it ships, and <tests> the built test file
# secret_setup_e2e. TESTING.md has the commands that build both.
#
# It boots one disk four times, with the test on_a_machine_with_a_chip_of_its_own as
# an ordinary user each time:
#
#   1. Debian as its image comes has a chip and no library for it: `setup` refuses. The
#      library is put in by the command that `setup` says. Then, on both systems: `setup`,
#      `set`, a run and eight at once, from end to end. The block opens for its user, and for
#      no other. With the service stopped, and with none, `setup` refuses, each in its
#      own words.
#   2. After a restart the block opens, and a run of the laptop as it was gets its value.
#      Another user clears the chip. The block opens no more, a run says that `setup` is
#      needed, and `setup` makes another.
#   3. The same disk with another chip: the block does not open. `setup` makes another
#      there, so it is not that the service does not work.
#   4. With no chip: `setup` refuses, and the block does not open.
#
# It needs qemu, swtpm, OVMF and genisoimage, and no root. It uses /dev/kvm where it may, and
# works without it too: the four boots took four and a half minutes so, on 16 cores. It
# downloads the system's image once, into CHIP_VM_DIR, and checks it against the hash below.
# **Arch takes an image from its mirrors after about three months.** Then put a newer one
# here, with the hash that is beside it.
#
# CI runs it on Debian where a pull request changes the lock. Before a release, run both by
# hand (`chip.yml`). The images are pinned, so a run each night would show nothing new.
set -euo pipefail

case "${1:-}" in
  debian)
    image=https://cloud.debian.org/images/cloud/trixie/20261231-2709/debian-13-genericcloud-amd64-20261231-2709.qcow2
    hash=a974d62fb00ccefba5bf134a63ada1702a2576fc5157c1ecf555ff1caac61801
    ;;
  arch)
    image=https://geo.mirror.pkgbuild.com/images/v20261215.640028/Arch-Linux-x86_64-cloudimg-20261215.640028.qcow2
    hash=3de1de012f79d1a1f7b06be245563f37074f02502361016419e3dcb35e64cb29
    ;;
  *)
    echo "usage: $0 debian|arch <cordelia> <tests>" >&2
    exit 2
    ;;
esac
system=$1
program=$(realpath "$2")
tests=$(realpath "$3")
dir=${CHIP_VM_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/cordelia-chip-vm}
firmware=${OVMF_DIR:-/usr/share/OVMF}

for needed in qemu-system-x86_64 qemu-img swtpm genisoimage curl sha256sum; do
  command -v "$needed" > /dev/null || { echo "$needed is not installed" >&2; exit 1; }
done
mkdir -p "$dir"
disk=$dir/${image##*/}
if [ ! -e "$disk" ]; then
  echo "downloading $image"
  curl -fSL --no-progress-meter --retry 3 -o "$disk.part" "$image"
  mv "$disk.part" "$disk"
fi
echo "$hash  $disk" | sha256sum -c - || { rm -f "$disk"; exit 1; }

work=$(mktemp -d "$dir/run-$system.XXXXXX")
vm='' chip=''
ends() {
  [ -z "$vm" ] || kill "$vm" 2> /dev/null || true
  [ -z "$chip" ] || kill "$chip" 2> /dev/null || true
  rm -rf "$work"
}
trap ends EXIT
mkdir -p "$work/seed" "$work/one-chip" "$work/another-chip"
cp "$program" "$work/seed/cordelia"
cp "$tests" "$work/seed/tests"
qemu-img create -q -f qcow2 -b "$disk" -F qcow2 "$work/disk.qcow2" 12G

# What the machine runs at each boot, as root. $1 is the boot's number.
cat > "$work/seed/guest.sh" << 'GUEST'
#!/bin/bash
export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
boot=$1
block=/var/lib/chip-test/block
install -d -m 755 /var/lib/chip-test
says() { echo "CHIP $*"; }
# try <user> <what is to be seen> <a sentence>
try() {
  local user=$1 seen=$2 sentence=$3 said ended=ok
  install -d -o "$user" -g "$user" "/home/$user/chip-test"
  [ "$seen" = keeps ] || install -o "$user" -g "$user" -m 600 "$block" "/home/$user/chip-test/block" 2> /dev/null
  said=$(cd "/home/$user" && setpriv --reuid="$user" --regid="$user" --init-groups env -i \
    PATH="$PATH" HOME="/home/$user" CORDELIA_TEST_CHIP="$seen" \
    CORDELIA_TEST_CHIP_PROGRAM=/usr/local/bin/cordelia \
    CORDELIA_TEST_CHIP_BLOCK="/home/$user/chip-test/block" \
    /usr/local/bin/tests --ignored --exact on_a_machine_with_a_chip_of_its_own --nocapture 2>&1) \
    || ended=FAILED
  # A run with no such test ends well too.
  grep -q '^test result: ok. 1 passed' <<< "$said" || ended=FAILED
  [ "$seen" != keeps ] || install -m 600 "/home/$user/chip-test/block" "$block" || ended=FAILED
  sed 's/^/     /' <<< "$said"
  says "$ended: $sentence"
}
# TPM2_Clear by the lockout handle, whose password is empty: what any user of the group tss can do.
clears() {
  usermod -aG tss carol
  setpriv --reuid=carol --regid=carol --init-groups python3 -c '
import struct
auth = struct.pack(">IHBH", 0x40000009, 0, 0, 0)
body = struct.pack(">II", 0x4000000A, len(auth)) + auth
chip = open("/dev/tpmrm0", "r+b", buffering=0)
chip.write(struct.pack(">HII", 0x8002, 10 + len(body), 0x126) + body)
raise SystemExit(struct.unpack(">I", chip.read(4096)[6:10])[0] != 0)'
}
says "boot $boot: $(systemctl --version | head -1), $(ls /dev/tpmrm0 2>&1)"
case $boot in
  1)
    if command -v apt-get > /dev/null; then
      try alice "no library" "a chip that systemd cannot use is refused"
      # The image can still be at its own updates, which hold the lock of the packages.
      waits='-o DPkg::Lock::Timeout=300'
      if (apt-get $waits update && apt-get $waits install -y libtss2-esys-3.0.2-0t64 libtss2-rc0t64) > /root/apt.log 2>&1; then
        says "ok: the command that it says puts the library in"
      else
        tail -5 /root/apt.log; says "FAILED: the command that it says puts the library in"
      fi
    fi
    try alice keeps "the chip keeps the seed, and setup, set, a run and eight at once go through"
    try alice opens "the block opens for its user"
    try bob "does not open" "the block does not open for another user"
    systemctl stop systemd-creds.socket
    try alice "a stopped service" "a service that was stopped is said as a failure"
    rm -f /run/systemd/io.systemd.Credentials
    try alice "no service" "a machine with no service is refused"
    ;;
  2)
    try alice opens "the block opens after a restart"
    try alice runs "a run after a restart gets the value"
    if clears; then says "ok: another user clears the chip"; else says "FAILED: another user clears the chip"; fi
    try alice "does not open" "a chip that was cleared opens nothing"
    try alice "runs nothing" "a run with a chip that was cleared says what to do"
    try alice keeps "setup again makes another"
    try alice opens "the other opens"
    ;;
  3)
    try alice "does not open" "the block does not open on another machine"
    try alice keeps "setup makes another on the other machine"
    ;;
  4)
    try alice "no chip" "a machine with no chip is refused"
    try alice "does not open" "the block does not open with no chip"
    ;;
esac
says "end of boot $boot"
sync
systemctl poweroff
GUEST

cat > "$work/seed/user-data" << 'DATA'
#cloud-config
users:
  - {name: alice, shell: /bin/bash}
  - {name: bob, shell: /bin/bash}
  - {name: carol, shell: /bin/bash}
runcmd:
  - mkdir -p /mnt/seed
  - mount -o ro /dev/disk/by-label/cidata /mnt/seed
  - install -m 755 /mnt/seed/cordelia /mnt/seed/tests /mnt/seed/guest.sh /usr/local/bin/
  - systemd-run --no-block --unit=chip-test /bin/bash -c "/usr/local/bin/guest.sh $(cat /mnt/seed/boot) > /dev/ttyS1 2>&1"
DATA

if [ -w /dev/kvm ]; then speed=(-accel kvm -cpu host) most=600; else speed=(-accel tcg,thread=multi -cpu max) most=3600; fi

# boots <n> <the folder of a chip, or none>
boots() {
  local n=$1 of=$2 began=$SECONDS with=()
  echo "$n" > "$work/seed/boot"
  # Another machine to cloud-init each time, so that it runs this again.
  printf 'instance-id: chip-%s\nlocal-hostname: chip\n' "$n" > "$work/seed/meta-data"
  rm -f "$work/seed.iso" "$work/chip.sock"
  genisoimage -quiet -output "$work/seed.iso" -volid cidata -joliet -rock "$work/seed"
  if [ "$of" != none ]; then
    swtpm socket --tpm2 --tpmstate dir="$work/$of" --ctrl type=unixio,path="$work/chip.sock" --terminate &
    chip=$!
    for _ in $(seq 50); do [ -S "$work/chip.sock" ] && break; sleep 0.2; done
    with=(-chardev "socket,id=chip,path=$work/chip.sock" -tpmdev emulator,id=tpm,chardev=chip -device tpm-tis,tpmdev=tpm)
  fi
  cp "$firmware/OVMF_VARS_4M.fd" "$work/vars.fd"
  timeout "$most" qemu-system-x86_64 -machine q35 "${speed[@]}" -smp 2 -m 2048 \
    -drive "if=pflash,format=raw,readonly=on,file=$firmware/OVMF_CODE_4M.fd" \
    -drive "if=pflash,format=raw,file=$work/vars.fd" \
    -drive "file=$work/disk.qcow2,if=virtio" -drive "file=$work/seed.iso,media=cdrom,readonly=on" \
    -nic user,model=virtio-net-pci -vga none -display none -monitor none \
    -serial "file:$work/console-$n.log" -serial "file:$work/said-$n.log" "${with[@]}" &
  vm=$!
  wait "$vm" || echo "boot $n: the machine did not end by itself"
  vm=''
  [ -z "$chip" ] || wait "$chip" || true
  chip=''
  tr -d '\r' < "$work/said-$n.log"
  if ! grep -q "^CHIP end of boot $n" "$work/said-$n.log"; then
    echo "boot $n: it did not come to its end. The end of its console:"
    tail -40 "$work/console-$n.log"
    exit 1
  fi
  echo "boot $n took $((SECONDS - began)) seconds"
}

boots 1 one-chip
boots 2 one-chip
boots 3 another-chip
boots 4 none

tr -d '\r' < <(cat "$work"/said-*.log) | grep '^CHIP ' > "$work/all"
# The library, and what stands before it, are Debian's alone.
case $system in debian) expected=18 ;; *) expected=16 ;; esac
passed=$(grep -c '^CHIP ok: ' "$work/all" || true)
echo "$system: $passed of $expected steps passed, in $SECONDS seconds"
! grep '^CHIP FAILED' "$work/all" && [ "$passed" = "$expected" ]
