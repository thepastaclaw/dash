P2P and network changes
-----------------------

Support for UPnP was dropped. If you want to open a port automatically, consider using the `-natpmp`
option instead, which now uses a built-in PCP or NAT-PMP implementation depending on router support.

Updated settings
------

- The GUI's former "Map port using UPnP" option is migrated to `natpmp` on startup if it is stored in
  the GUI's own settings, from releases before v23.1.0. An `upnp` entry in `settings.json` is ignored.

Build system
------------

- The miniupnpc and libnatpmp dependencies were removed, together with the `WITH_MINIUPNPC` and
  `WITH_NATPMP` CMake options and the `NO_UPNP` and `NO_NATPMP` depends options.
