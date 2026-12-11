# librvlboot

Boot2 packaging and NAND installation routines for Wii homebrew.

This library is under development. Interfaces and behavior may change. See also the BUGS section.

Only touch this if you are intimately familiar with the Wii's boot process and how BootMii works. If you are unsure,
this is not for you.

## Building

Requires devkitPPC:

```sh
make
```

This builds `lib/librvlboot.a`. Public headers are in `include/`. Link applications with `-lrvlboot`.

## License

MPL-2.0. See `LICENSE`.

## Bugs

1) I have not tested anything related to uninstalling BootMii

2) The official HackMii installer does not agree completely with us and will display an error instead of offering an uninstall.

3) All documentation is in my head.
