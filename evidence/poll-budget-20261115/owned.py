import os,signal,subprocess,time

def run(command,environment,log,seconds):
    started=time.monotonic();timed_out=False;members=[];status=None
    with log.open('w') as output:
        child=subprocess.Popen(command,env=environment,stdout=output,stderr=subprocess.STDOUT,
                               start_new_session=True)
        try:
            while True:
                # Reserve the leader's PID until all descendants in its owned
                # group have been signalled; never signal after final reap.
                status=os.waitid(os.P_PID,child.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
                if status is not None:break
                if time.monotonic()-started>=seconds:timed_out=True;break
                time.sleep(.01)
        finally:
            if child.returncode is None:
                # Darwin returns EPERM for a group consisting only of a zombie
                # leader. Keep its PID reserved while observing numeric group
                # membership, and signal only if a live owned member remains.
                rows=subprocess.check_output(['ps','-Ao','pid=,pgid=,stat='],text=True,
                                             timeout=2).splitlines()
                members=[int(row.split()[0]) for row in rows if len(row.split())==3
                         and int(row.split()[1])==child.pid
                         and not row.split()[2].startswith('Z')]
                if members:
                    try:os.killpg(child.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                child.wait(timeout=3)
    assert log.stat().st_size <= 16<<20
    return dict(command=command,returncode=child.returncode,timed_out=timed_out,
                seconds=time.monotonic()-started,owned_group_members_before_reap=members,
                leaked_descendants=bool(status is not None and any(p!=child.pid for p in members)),
                owned_group_retired_before_leader_reap=True)
