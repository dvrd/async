#!/usr/bin/env python3
"""Build a numeric-connect feature probe against a core without that capability."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--odin',required=True,help='Actual compiler executable, not a wrapper overriding ODIN_ROOT')
parser.add_argument('--old-core-root',required=True)
args=parser.parse_args()
source=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='async-connect-oldcore-') as temporary:
    root=Path(temporary)
    # A one-package collection keeps the test independent of unrelated projects.
    collection=root/'packages';collection.mkdir()
    (collection/'async').symlink_to(source,target_is_directory=True)
    (root/'app').mkdir()
    (root/'app/main.odin').write_text('''package main
import async "fixture:async"
import "core:net"
main :: proc() {
 assert(!async.connect_supported())
 r:async.Runtime
 assert(async.init(&r,{workers=1,task_capacity=1,io_capacity=1}).kind==.None)
 defer async.destroy(&r)
 task:=async.Task{resume=proc(_:rawptr)->async.Resume_Result{return .Done}}
 assert(async.register(&r,&task).kind==.None)
 _,error:=async.begin_connect(&r,&task,{net.IP4_Loopback,80})
 assert(error.kind==.Unsupported)
 tcp,te:=async.listen(&r,&task,{net.IP4_Loopback,0});assert(te.kind==.None)
 assert(async.close(tcp).kind==.None)
 if async.udp_supported() {
  udp,ue:=async.bind_udp(&r,&task,{net.IP4_Loopback,0});assert(ue.kind==.None)
  assert(async.close_udp(udp).kind==.None)
 }
 async.wake(&r,&task);assert(async.start(&r).kind==.None);async.wait_idle(&r)
}
''')
    environment=os.environ.copy();environment['ODIN_ROOT']=args.old_core_root
    binary=root/'fixture'
    subprocess.run([args.odin,'build',str(root/'app'),'-collection:fixture='+str(collection),'-sanitize:address','-warnings-as-errors','-out:'+str(binary)],env=environment,check=True)
    subprocess.run([str(binary)],check=True,timeout=5)
print('Older-core compatibility: connect Unsupported; existing TCP and available UDP still usable')
