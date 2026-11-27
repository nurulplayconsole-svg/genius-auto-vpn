import os,sys,re,time,json
import fleet as f
def main():
    os.umask(0o077);f.need(os.geteuid()==0,'ROOT_REQUIRED')
    a=sys.argv[1:]
    if a==['preflight']:f.preflight()
    elif a==['init']:f.init()
    elif a==['guard']:
        f.RUN.mkdir(mode=0o700,exist_ok=True)
        with f.lock():f.ready_secrets(f.load());f.guard_init()
    elif a and a[0]=='hook':f.hook(a[1:])
    elif a==['refresh']:
        with f.lock():f.refresh(f.load())
    elif a==['monitor']:f.monitor()
    elif a==['status']:
        with f.lock():s=f.status(f.load())
        for r in s['rows']:print(json.dumps(r))
        print('V6_CUSTOMER_ROUTING=AUTOMATIC_FOR_SYNCED_PEERS')
        print('RESULT=R71_STATUS_READ_COMPLETE')
    else:raise ValueError('COMMAND')
if __name__=='__main__':
    try:main()
    except BlockingIOError:
        if sys.argv[1:] in (['refresh'],['monitor']):sys.exit(0)
        raise SystemExit(1)
    except Exception as e:
        s=str(e);print('R70_REVIEW='+ (s if re.fullmatch('[A-Z][A-Z0-9_]{0,80}',s) else type(e).__name__),flush=True);raise SystemExit(1) from None
