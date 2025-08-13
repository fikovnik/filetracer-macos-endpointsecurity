# macOS File Tracer

A proof-of-concept file tracer for macOS that monitors file system operations in real-time using the [EndpointSecurity framework](https://developer.apple.com/documentation/endpointsecurity).

## Overview

This tool demonstrates how to use macOS's [EndpointSecurity framework](https://developer.apple.com/documentation/endpointsecurity) to trace file system operations performed by a target process.
It launches a specified program and monitors its file-related operations executed.

The EndpointSecurity framework requires an entitlement from Apple and proper code signature.
Without it can run with adhoc signature but requires **SIP to be disabled** and run as **root**.

## Usage

```
$ sudo ./filetracer /bin/ls -l
open    /
open    /System/Volumes/Preboot/Cryptexes/OS
stat    /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld
open    /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld
close   /
close   /System/Volumes/Preboot/Cryptexes/OS
close   /System/Volumes/Preboot/Cryptexes/OS
close   /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld
close   /System/Volumes/Preboot/Cryptexes/OS
close   /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld
stat    /bin/ls
open    /bin/ls
close   /bin/ls
open    /bin/ls
close   /bin/ls
open    /dev/dtracehelper
close   /dev/dtracehelper
getattr /bin/ls
access  /bin
open    /bin
close   /bin
open    /usr/share/locale/en_US.UTF-8/LC_COLLATE
close   /usr/share/locale/en_US.UTF-8/LC_COLLATE
open    /usr/share/locale/C.UTF-8/LC_CTYPE
close   /usr/share/locale/C.UTF-8/LC_CTYPE
open    /usr/share/locale/en_US.UTF-8/LC_MONETARY
close   /usr/share/locale/en_US.UTF-8/LC_MONETARY
open    /usr/share/locale/en_US.UTF-8/LC_NUMERIC
close   /usr/share/locale/en_US.UTF-8/LC_NUMERIC
open    /usr/share/locale/en_US.UTF-8/LC_TIME
close   /usr/share/locale/en_US.UTF-8/LC_TIME
open    /usr/share/locale/en_US.UTF-8/LC_MESSAGES/LC_MESSAGES
close   /usr/share/locale/en_US.UTF-8/LC_MESSAGES/LC_MESSAGES
stat    /Users/krikava/Sync/Research/Projects/r4r/macos-tracer/t1
open    /Users/krikava/Sync/Research/Projects/r4r/macos-tracer/t1
total 200
-rwxr-xr-x  1 krikava  staff  85056 Aug 13 17:17 filetracer
-rw-r--r--  1 krikava  staff   7819 Aug 13 17:17 filetracer.cpp
drwxr-xr-x  3 krikava  staff     96 Aug 13 17:17 filetracer.dSYM
-rw-r--r--@ 1 krikava  staff    258 Aug 13 15:53 filetracer.entitlements
-rw-r--r--  1 krikava  staff    375 Aug 13 17:17 Makefile
```
