#!/usr/bin/env bash
# What is building right now, and how much memory is left.
free -m | sed -n '1,3p'
uptime
top -b -n 1 -o %CPU | sed -n '7,20p' | cut -c1-160
ps -eo pid,etimes,args | grep -E 'cargo|rustc|bitcoind' | grep -v grep | cut -c1-230
