package connection

import async ".."

// Nonconsuming point-in-time queue observation on a live owner-thread transport.
// This exposes no borrowed Socket or native descriptor. Establish protocol and
// operation idleness separately before using Empty to permit another exchange;
// bytes or closure can still arrive after the observation. No drive, wait,
// callback, allocation, deadline replacement or adapter mutation occurs here.
probe_stream :: proc(s:^Transport)->(async.Stream_Probe,async.Error) {
 if s==nil || s._self!=s || s._executor==nil {return .Invalid,{kind=.Invalid_Config}}
 if !owns(s) {return .Invalid,{kind=.Wrong_Task}}
 if s._closing || s._closed {return .Invalid,{kind=.Closed}}
 return async.probe_stream(s._socket)
}
