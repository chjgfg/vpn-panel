"""回归测试使用内存数据库和替身，绝不对真实 VPN 调用安装、卸载或停止。"""
import http.client, json, os, runpy, signal, sqlite3, subprocess, sys, threading, unittest
from pathlib import Path
from unittest.mock import patch, Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import deploy
from src import monitor as m, panel, service as s, accounts, iplimits, history
from windows import launcher


class Stats(unittest.TestCase):
    def setUp(self):
        self.db=m.Store(':memory:')
        self.ip='192.0.2.12'
        self.key=(self.ip,1234,'abc')
    def tearDown(self):
        self.db.db.close()
    def test_socket_filter(self):
        text='0 0 10.0.0.1:443 [::ffff:192.0.2.12]:1234 users:(("xray",pid=40,fd=3)) sk:abc bytes_received:14 bytes_acked:7 rtt:2.3/1'
        self.assertEqual(m.sockets(text,4),{})
        self.assertEqual(m.sockets(text.replace(':443 ',':80 '),40),{})
        self.assertEqual(m.sockets(text,40),{self.key:(14,7,2.3)})
    def test_first_sample_restart_and_close(self):
        for ts,up,down in [(1000,400,500),(1002,403,508),(1004,403,508)]:
            self.db.sample(ts,{self.key:(up,down,1)}, {})
        self.db.sample(1006,{}, {})
        self.db.sample(1008,{(self.ip,1234,'new'):(9,11,2)}, {})
        row=self.db.ip_page({},now=1008)['rows'][0]
        self.assertEqual((row['up'],row['down'],row['count']),(12,19,2))
        self.db.prev=None
        self.db.sample(1010,{self.key:(400,500,1)}, {})
        row=self.db.ip_page({},now=1010)['rows'][0]
        self.assertEqual((row['up'],row['down']),(12,19))
    def test_ip_pages(self):
        now=history.boundary('2026-12-02')
        ips=[f'192.0.2.{i}' for i in range(1,24)]
        self.db.db.executemany('INSERT INTO daily VALUES(?,?,?,?,?,?,?)',
            [('2026-12-01',ip,1,2,1,now-100,now-100+i) for i,ip in enumerate(ips)])
        self.db.db.execute('INSERT INTO daily VALUES(?,?,?,?,?,?,?)',('2026-11-30',ips[0],10,20,2,1,2))
        for ip in (ips[0],'2001:db8::a'):
            self.db.db.execute('INSERT INTO ip_limits VALUES(?,1,2,3,1)',(ip,))
        self.db.sample(now,{}, {})
        self.db.sample(now+2,{(ip,i,str(i)):(4,5,1) for i,ip in enumerate([ips[0],ips[1],ips[0]])}, {})
        def query(**args):return self.db.ip_page(args,now=now+2)
        first=query()
        self.assertEqual((first['total'],first['size'],len(first['rows'])),(24,10,10))
        top=first['rows'][0]
        self.assertEqual((top['ip'],top['online'],top['up'],top['down'],top['today'],top['used']),
                         (ips[0],2,19,32,18,21))
        self.assertTrue(top['rule']['blocked'])
        self.assertEqual([r['ip'] for r in first['rows'][:3]], [ips[0],ips[1],ips[-1]])
        last=query(page=999)
        self.assertEqual((last['page'],len(last['rows'])),(3,4))
        self.assertEqual(len({r['ip'] for res in (first,query(page=2),last) for r in res['rows']}),24)
        found=query(q=' DB8::A ',page=3)
        self.assertEqual((found['allTotal'],found['total'],found['page']),(24,1,1))
        self.assertEqual(found['rows'][0]['used'],0)
        self.assertTrue(found['rows'][0]['rule']['blocked'])
        self.assertEqual(query(q='%')['rows'],[])
        self.assertEqual(len(query(size=20)['rows']),20)
        detail=self.db.snapshot(ips[0],now=now+2)
        self.assertEqual((detail['used'],detail['rule']),(top['used'],top['rule']))
        for args in [dict(page=False),dict(page=0),dict(size=1),dict(q=[]),dict(q='a'*65)]:
            with self.assertRaises(ValueError):query(**args)

    def test_access(self):
        e=m.access('2026/12/13 01:00:00 from tcp:192.0.2.12:54321 accepted tcp:example.com:443 [x -> y]')
        self.assertEqual(e,(self.ip,54321,'tcp','example.com',443))
        self.assertIsNone(m.access('from 192.0.2.12:54321 rejected tcp:example.com:443'))
        self.assertIsNone(m.access('from 192.0.2.12:54321 accepted tcp:example.com/private:443'))
        self.db.add_visit(1000,e)
        self.assertEqual(self.db.snapshot(self.ip)['hosts'][0][:2],('example.com',1))
        self.db.sample(1000+8*86400,{}, {})
        self.assertFalse(self.db.snapshot(self.ip)['visits'])
    def test_date(self):
        self.assertNotEqual(m.day(57599),m.day(57600))


class Lifecycle(unittest.TestCase):
    def test_pause_restart_resume(self):
        state={'active':True,'paused':False}
        def ctl(action,*args,**kw):
            if action=='is-active': return
            self.assertIn(action,('start','stop'))
            state['active']=action=='start'
        with patch.object(s,'installed',return_value=True),patch.object(s,'PAUSE') as marker,patch.object(s,'atomic',side_effect=lambda *a:state.update(paused=True)),patch.object(s,'status',side_effect=lambda:{'ActiveState':'active' if state['active'] else 'inactive'}),patch.object(s,'ctl',side_effect=ctl) as calls,patch.object(s,'execute_script') as scripts:
            marker.exists.side_effect=lambda:state['paused']
            marker.unlink.side_effect=lambda **kw:state.update(paused=False)
            s.control('pause')
            self.assertEqual(state,dict(active=False,paused=True))
            self.assertEqual(calls.call_count,1)
            s.control('resume')
            self.assertEqual(state,dict(active=True,paused=False))
            scripts.assert_not_called()

    def test_manual_only(self):
        for name in ('main.py','deploy.py','src/panel.py','windows/launcher.py'):
            source=(s.ROOT/name).read_text('utf8')
            for old in ('NOTIFY_SOCKET','vpn-panel.service',"'apply'",'svc.PANEL'):
                self.assertNotIn(old,source,name)
        script=s.verify_script('install').read_text('utf8')
        for marker in (s.PAUSE,s.STOP):
            self.assertIn('ConditionPathExists=!'+marker.as_posix(),script)
        self.assertNotIn('BindsTo=',script)

    def test_client_routes(self):
        ip='192.0.2.47'
        source=s.verify_script('install').read_text('utf8').split("'\n",1)[1].rsplit('\nPY',1)[0]
        ns={'__name__':'test'}
        with patch.dict(os.environ,SERVER_IP=ip):
            exec(compile(source,'install.sh','exec'),ns)
        server,cfg=ns['build']('client-id','not-a-real-private-key','public','01234567')
        routes=[f'IP-CIDR,{ip}/32,DIRECT,no-resolve','IP-CIDR,127.0.0.0/8,DIRECT,no-resolve','MATCH,PROXY']
        self.assertEqual(cfg['rules'],routes)
        self.assertEqual(cfg['tun'],{'route-exclude-address':[ip+'/32']})
        legacy=dict(cfg,rules=['MATCH,PROXY']);legacy.pop('tun')
        with patch.object(s,'installed',return_value=True),patch.object(s,'BASE') as base:
            file=(base/'clash.yaml')
            file.stat.return_value.st_size=1024
            for original in (cfg,legacy):
                file.read_bytes.side_effect=[json.dumps(original).encode(),json.dumps(server).encode()]
                self.assertEqual(json.loads(s.client_file(ip)),cfg)
            file.write_bytes.assert_not_called()
            other=accounts.change(server,'add-user','guest')
            file.read_bytes.side_effect=[json.dumps(legacy).encode(),json.dumps(other).encode()]
            with patch.object(accounts,'read_config',return_value=other):
                guest=json.loads(accounts.client(ip,'guest'))
                self.assertNotEqual(guest['proxies'][0]['uuid'],'client-id')
                self.assertEqual(guest['rules'],routes)
                self.assertEqual(guest['tun'],cfg['tun'])
            file.read_bytes.side_effect=[json.dumps(dict(cfg,mode='global')).encode(),json.dumps(server).encode()]
            with self.assertRaises(ValueError): s.client_file(ip)

    def test_direct_ssh(self):
        for opt in ('ProxyCommand=none','ProxyJump=none','ControlPath=none','StrictHostKeyChecking=yes'):
            self.assertIn(opt,launcher.SSH)

    def test_main_entry(self):
        entry=str(s.ROOT/'main.py')
        with patch.object(deploy,'main') as start,patch.object(sys,'argv',[entry]):
            runpy.run_path(entry,run_name='main')
            start.assert_not_called()
            runpy.run_path(entry,run_name='__main__')
            with patch.object(sys,'argv',[entry,'check']),self.assertRaises(SystemExit):
                runpy.run_path(entry,run_name='__main__')
            start.assert_called_once_with(['run'])
        self.assertIn('main.py',launcher.FILES)

    def test_foreground_shutdown_and_rebind(self):
        # 使用真实 HTTP、SQLite、线程与空闲子进程，替换 Linux 专用的环境和 journalctl。
        cfg={'PANEL_PREFIX':'smoke-test','PANEL_PORT':'0','PANEL_PASSWORD':'a'*30,'SERVER_IP':'192.0.2.1'}
        db=m.Store(':memory:')
        child=subprocess.Popen([sys.executable,'-B','-u','-c','import time;time.sleep(12)'],
                               stdout=subprocess.PIPE,text=True)
        self.addCleanup(lambda:child.kill() if child.poll() is None else None)
        real_server=panel.server
        started=threading.Event()
        observed=[]
        def bind(app,port):
            http=real_server(app,port)
            observed.append(http.server_port)
            started.set()
            return http
        def visit():
            try:
                if started.wait(3):
                    client=http.client.HTTPConnection('127.0.0.1',observed[0],timeout=3)
                    client.request('GET','/smoke-test/')
                    observed.append(client.getresponse().status)
                    client.close()
            finally:
                signal.raise_signal(signal.SIGINT)
        old_handler=signal.getsignal(signal.SIGINT)
        with (patch.object(panel,'server',side_effect=bind),patch.object(m,'Store',return_value=db),
              patch.object(s,'installed',return_value=False),patch.object(s,'ctl') as ctl,
              patch.object(s,'execute_script') as scripts,patch.object(subprocess,'Popen',return_value=child),
              patch.object(deploy,'check',return_value=cfg),patch.object(s,'STATE') as state,
              patch.object(deploy.os,'umask')):
            visitor=threading.Thread(target=visit)
            visitor.start()
            with patch.object(sys,'argv',['main.py']):
                runpy.run_path(str(s.ROOT/'main.py'),run_name='__main__')
            visitor.join(4)
            state.mkdir.assert_called_once_with(mode=0o700,exist_ok=True)
            ctl.assert_not_called();scripts.assert_not_called()
        self.assertEqual(observed[1:],[200])
        self.assertEqual(signal.getsignal(signal.SIGINT),old_handler)
        self.assertIsNotNone(child.poll())
        with self.assertRaises(sqlite3.ProgrammingError):db.db.execute('SELECT 1')
        with real_server(None,observed[0]) as rebound:
            self.assertEqual(rebound.server_port,observed[0])

    def test_check_never_starts_panel(self):
        with (patch.object(deploy,'check') as check,patch.object(deploy.os,'umask'),
              patch.object(panel,'foreground') as foreground,patch.object(s,'ctl') as ctl):
            deploy.main(['check'])
            check.assert_called_once()
            for action in ('apply','start','stop','rollback'):
                with self.assertRaises(SystemExit): deploy.main([action])
            foreground.assert_not_called();ctl.assert_not_called()

    def test_prefix_settings(self):
        with patch.object(s,'ROOT') as root:
            env=root/'.env'
            env.is_symlink.return_value=False
            env.stat.return_value=Mock(st_uid=0,st_mode=0o600)
            base='SERVER_IP=192.0.2.7\nPANEL_PORT=18761\nPANEL_PASSWORD='+'a'*30+'\n'
            for suffix in ('','PANEL_PREFIX=','PANEL_PREFIX=///','PANEL_PREFIX=../test',
                           'PANEL_PREFIX=test?token','PANEL_PREFIX=abc/def','PANEL_PREFIX=CHANGE_ME',
                           'PANEL_PREFIX=ok\nPANEL_PREFIX=again'):
                env.read_text.return_value=base+suffix
                with self.assertRaises(ValueError):s.settings()
            env.read_text.return_value=base+'PANEL_PREFIX=/test-panel01234567/'
            cfg=s.settings()
            self.assertEqual(cfg['PANEL_PREFIX'],'test-panel01234567')
            self.assertEqual(launcher.panel_url(cfg),'http://127.0.0.1:18761/test-panel01234567/')

    def test_panel_host_settings(self):
        with patch.object(s,'ROOT') as root:
            env=root/'.env'
            env.is_symlink.return_value=False
            env.stat.return_value=Mock(st_uid=0,st_mode=0o600)
            base='SERVER_IP=192.0.2.7\nPANEL_PORT=8087\nPANEL_PREFIX=test-panel\nPANEL_PASSWORD=test\n'
            env.read_text.return_value=base
            self.assertEqual(s.settings()['PANEL_HOST'],'127.0.0.1')
            env.read_text.return_value=base+'PANEL_HOST=0.0.0.0'
            cfg=s.settings()
            self.assertEqual((cfg['PANEL_HOST'],cfg['SERVER_IP']),('0.0.0.0','192.0.2.7'))
            self.assertEqual(launcher.panel_url(s.settings(connection_only=True)),'http://127.0.0.1:8087/test-panel/')
            for value in ('','localhost','0.0.0.0:8087','0.0.0.0\nPANEL_HOST=127.0.0.1'):
                env.read_text.return_value=base+'PANEL_HOST='+value
                with self.assertRaises(ValueError): s.settings()
            env.read_text.return_value=base.replace('192.0.2.7','0.0.0.0')
            with self.assertRaisesRegex(ValueError,'SERVER_IP'): s.settings()

    def test_custom_panel_password(self):
        with patch.object(s,'ROOT') as root:
            env=root/'.env'
            env.is_symlink.return_value=False
            env.stat.return_value=Mock(st_uid=0,st_mode=0o600)
            base='SERVER_IP=192.0.2.7\nPANEL_PORT=18761\nPANEL_PREFIX=test-panel\n'
            for password in ('0','007123','数字 42.#=!?','字'*256):
                env.read_text.return_value=base+'PANEL_PASSWORD='+password+'\n'
                self.assertEqual(s.settings()['PANEL_PASSWORD'],password)
            for line in ('','PANEL_PASSWORD=','PANEL_PASSWORD=   ','PANEL_PASSWORD=CHANGE_ME','PANEL_PASSWORD='+'a'*257):
                env.read_text.return_value=base+line
                with self.assertRaisesRegex(ValueError,'PANEL_PASSWORD'): s.settings()
                self.assertNotIn('PANEL_PASSWORD',s.settings(connection_only=True))

    def test_direct_shell_without_password(self):
        with patch.object(s,'ROOT') as root,patch.object(subprocess,'call',return_value=0) as shell:
            (root/'.env').read_text.return_value='SERVER_IP=192.0.2.44'
            self.assertEqual(launcher.direct_shell(),0)
            shell.assert_called_once_with(launcher.SSH+['-o','ClearAllForwardings=yes','192.0.2.44'])

    def test_manifest(self):
        for key in s.HASHES:
            path=s.verify_script(key)
            body=path.read_text(encoding='utf-8').split("'\n",1)[1].rsplit('\nPY',1)[0]
            compile(body,str(path),'exec')
        with patch.dict(s.HASHES,{'install':'0'*64}):
            with self.assertRaises(ValueError):s.verify_script('install')
    def test_no_unconfirmed_or_running_uninstall(self):
        with patch.object(s,'installed',return_value=True),patch.object(s,'status',return_value={'ActiveState':'active'}),patch.object(s,'PAUSE') as marker,patch.object(subprocess,'run') as run:
            marker.exists.return_value=True
            for answer in ['','DELETE /root/my-vpn']:
                with self.assertRaises(ValueError):s.execute_script('uninstall','',answer)
            run.assert_not_called()
    def test_only_project_scripts(self):
        with patch.object(s,'PAUSE') as marker,patch.object(s,'BASE') as base,patch.object(s,'installed',side_effect=[False,True,True]),patch.object(s,'status',return_value={'ActiveState':'inactive'}),patch.object(subprocess,'run') as run:
            marker.exists.return_value=True
            base.exists.return_value=False
            run.return_value=Mock(returncode=0,stdout=b'LOCAL_OK:')
            s.execute_script('install','192.0.2.7','')
            self.assertEqual(run.call_args.args[0][1],str(s.ROOT/'scripts/install.sh'))
            self.assertNotIn('PANEL_PASSWORD',run.call_args.kwargs['env'])
            run.return_value=Mock(returncode=0,stdout=b'UNINSTALLED:')
            s.execute_script('uninstall','','DELETE /root/my-vpn')
            self.assertIn('/bin/bash ./scripts/uninstall.sh',run.call_args.args[0])
            self.assertEqual(run.call_args.kwargs['cwd'],s.ROOT)


class Pagination(unittest.TestCase):
    def setUp(self):
        self.store=m.Store(':memory:')
        self.addCleanup(self.store.db.close)
        self.t=history.boundary('2026-12-12T23:59')
        self.ip='192.0.2.8'

    def test_time_and_filters(self):
        self.assertEqual(history.boundary('2026-12-12',True),self.t+60)
        self.assertEqual(history.boundary('2026-12-12T23:59:03',True),self.t+4)
        self.assertEqual(m.day(self.t+60),'2026-12-13')
        for sec in (-1,0,59,60):
            self.store.add_visit(self.t+sec,(self.ip,8888,'tcp','docs.example.org',443),'alpha')
        for ip,proto,host,target in [('192.0.2.81','tcp','docs.example.org',443),(self.ip,'udp','docs.example.org',443),
                (self.ip,'tcp','docs.invalid',443),(self.ip,'tcp','docs.example.org',80)]:
            self.store.add_visit(self.t+5,(ip,8888,proto,host,target),'alpha')
        filters=dict(ip=self.ip,proto='TCP',port='443',host='EXAMPLE',q='DOCS',start='2026-12-12T23:59',
                     end='2026-12-12T23:59',user='alpha',kind='proxy')
        def find(**changes):return history.search(self.store,dict(filters,**changes),self.t+120)
        self.assertEqual([r[0] for r in find()['rows']],[self.t+59,self.t])
        for key in ['ip','proto','port','host','start','end']:
            self.assertEqual(find(**{key:''})['total'],3,key)
        self.assertEqual(find(q='not-found')['total'],0)
        self.assertEqual(find(host="' OR 1=1")['total'],0)
        self.assertEqual(find(end='2026-12-12')['total'],2)
        self.assertEqual(find(user='~')['total'],0)
        self.assertEqual(find(kind='browser')['total'],0)
        self.assertEqual(history.search(self.store,{},self.t+8*86400)['total'],0)

    def test_stable_paging(self):
        for i in range(644):
            self.store.add_visit(self.t,(self.ip,123,'tcp',str(i)+'.example.org',443))
        def query(**params):return history.search(self.store,params,self.t)
        first=query()
        self.assertEqual((first['total'],len(first['rows'])),(644,50))
        self.store.add_visit(self.t,(self.ip,123,'tcp','new.example.org',443))
        self.assertEqual(query(page=2)['rows'][0],first['rows'][-1])
        second=query(page=2,anchor=first['anchor'])
        self.assertEqual(second['rows'][0][4],'593.example.org')
        self.assertEqual(second['total'],644)
        last=query(page=999,size=200,anchor=first['anchor'])
        self.assertEqual((last['page'],len(last['rows'])),(4,44))
        self.assertEqual(query(q='missing',page=2)['page'],1)

    def test_audit(self):
        for n in range(27):self.store.audit('动作 '+str(n),'成功')
        self.assertNotIn('audit',self.store.snapshot())
        first=history.paginate(self.store,{},audit=True)
        self.assertEqual((first['total'],len(first['rows'])),(27,5))
        self.store.audit('新操作','开始')
        last=history.paginate(self.store,dict(page=6,anchor=first['anchor']),audit=True)
        self.assertEqual([r[1] for r in last['rows']],['动作 1','动作 0'])
        self.assertEqual(history.paginate(self.store,dict(size=10),audit=True)['total'],28)

    def test_invalid(self):
        for fields in [dict(page=0),dict(page=True),dict(anchor=-1),dict(size=10000),dict(port='0'),
                       dict(port='65536'),dict(proto='ftp'),dict(ip='192.'),dict(start='2026-12-12T23:59',end='2026-12-12T23:58'),
                       dict(start='2026-02-29'),dict(end='2026-12-13T00:00Z')]:
            with self.assertRaises(ValueError):history.search(self.store,fields,self.t)
        with self.assertRaises(ValueError):history.paginate(self.store,dict(size=200),audit=True)


class SourceLimits(unittest.TestCase):
    def setUp(self):
        self.store=m.Store(':memory:')
        self.addCleanup(self.store.db.close)
        self.policy=self.store.policies
        self.ip='192.0.2.5'
        self.store.db.execute('INSERT INTO daily VALUES(?,?,?,?,?,?,?)',('2026-12-01',self.ip,10,0,1,1,1))
        self.store.db.commit()  # 模拟此前已完成的采样事务
        self.data=dict(ip=self.ip,up=2,down=8,quota=1,blocked=False)

    def test_rules_scope(self):
        text=iplimits.ruleset([(self.ip,2,8,False),('2001:db8::1',0,0,True)],True)
        self.assertIn('ip saddr 192.0.2.5 tcp dport 443 ct direction original limit rate over 250000 bytes/second',text)
        self.assertIn('ip daddr 192.0.2.5 tcp sport 443 ct direction reply limit rate over 1000000 bytes/second',text)
        self.assertIn('ip6 saddr 2001:db8::1 tcp dport 443 ct direction original counter drop',text)
        self.assertEqual(text.count('counter drop'),4)
        self.assertEqual(iplimits.ruleset([],True),'delete table inet vp_source_qos\n')
        self.assertEqual(iplimits.ruleset([],False),'')
        for line in text.splitlines():
            if 'drop' in line:self.assertIn('port 443 ct direction',line)

    @patch.object(s,'installed',return_value=True)
    @patch.object(iplimits,'apply')
    def test_enforce_reset_and_undo(self,apply,_):
        self.policy.update(self.data,'2026-12')
        apply.assert_called_once_with(((self.ip,2,8,False),))
        self.policy.sync('2026-12',True)
        self.assertEqual(apply.call_count,1)
        self.store.db.execute('UPDATE daily SET down=?',(iplimits.GIB-10,))
        self.policy.sync('2026-12',True)
        apply.assert_called_with(((self.ip,2,8,True),))
        self.policy.sync('2027-01',True)
        apply.assert_called_with(((self.ip,2,8,False),))
        self.policy.update(dict(self.data,blocked=True),'2027-01')
        restored=iplimits.Policies(self.store)
        restored.sync('2027-02',True)
        apply.assert_called_with(((self.ip,2,8,True),))
        restored.update(dict(self.data,up=0,down=0,quota=0),'2027-02')
        apply.assert_called_with(())
        self.assertEqual(restored.read('2027-02'),{})

    @patch.object(s,'installed',return_value=True)
    @patch.object(iplimits,'apply')
    def test_invalid_and_failed_updates(self,apply,_):
        for bad in [dict(ip='0.0.0.0/0'),dict(ip='127.0.0.1'),dict(ip='192.0.2.6'),dict(up=True),dict(quota=-1),dict(down=10001)]:
            with self.assertRaises(ValueError):self.policy.update(dict(self.data,**bad),'2026-12')
        apply.assert_not_called()
        apply.side_effect=RuntimeError('nft unavailable')
        with self.assertRaises(RuntimeError):self.policy.update(self.data,'2026-12')
        self.assertFalse(self.policy.read('2026-12'))

    @patch.object(s,'installed',return_value=True)
    @patch.object(iplimits,'apply')
    def test_audit_rollback_and_uninstall(self,apply,_):
        with patch.object(self.store,'append_audit',side_effect=sqlite3.OperationalError):
            with self.assertRaises(sqlite3.OperationalError):self.policy.update(self.data,'2026-12')
        self.assertFalse(self.policy.read('2026-12'))
        apply.assert_called_with(())
        self.policy.update(self.data,'2026-12')
        with patch.object(s,'execute_script',side_effect=ValueError):
            with self.assertRaises(ValueError):self.policy.uninstall('192.0.2.1','')
        self.assertIn(self.ip,self.policy.read('2026-12'))
        apply.assert_called_with(((self.ip,2,8,False),))
        with patch.object(s,'execute_script',side_effect=lambda *args,before_uninstall:before_uninstall()):
            self.policy.uninstall('192.0.2.1','DELETE /root/my-vpn')
        apply.assert_called_with(())
        self.assertFalse(self.policy.read('2026-12'))

    def test_nft_ownership_and_check(self):
        with patch.object(s,'run',side_effect=['{"nftables":[{"table":{"name":"vp_source_qos","family":"inet"}}]}','{"nftables":[]}']),patch.object(subprocess,'run') as run:
            with self.assertRaises(RuntimeError):iplimits.apply(())
            run.assert_not_called()
        with patch.object(s,'run',return_value='{"nftables":[]}'),patch.object(subprocess,'run') as run:
            run.side_effect=subprocess.CalledProcessError(1,'nft')
            with self.assertRaises(RuntimeError):iplimits.apply(((self.ip,1,0,False),))
            self.assertEqual(run.call_count,1)
            self.assertIn('-c',run.call_args.args[0])


class Http(unittest.TestCase):
    def setUp(self):
        self.cfg={'PANEL_PREFIX':'test-panel01234567','PANEL_PASSWORD':'07.测#=!','SERVER_IP':'192.0.2.1'}
        self.app=panel.App(self.cfg,m.Store(':memory:'))
        self.server=panel.server(self.app,0)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.port=self.server.server_port
        self.headers={'Origin':'http://127.0.0.1:'+str(self.port),'Content-Type':'application/json'}
    def req(self,path,body=None,*,raw=False):
        if not raw:
            path='/'+self.cfg['PANEL_PREFIX']+path
        con=http.client.HTTPConnection('127.0.0.1',self.port,timeout=3)
        con.request('GET' if body is None else 'POST',path,None if body is None else json.dumps(body),self.headers)
        r=con.getresponse();data=r.read();con.close()
        return r,data
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join();self.app.store.db.close()
    def test_direct_and_tunnel(self):
        self.headers['Host']='192.0.2.1:'+str(self.port)
        self.assertEqual(self.req('/')[0].status,403)
        self.cfg['PANEL_HOST']='0.0.0.0'
        # 测试只开放回环套接字，同时核对真正传给 HTTPServer 的监听参数。
        def local_only(address,handler):
            self.assertEqual(address,('0.0.0.0',0))
            return original(('127.0.0.1',0),handler)
        original=panel.ThreadingHTTPServer
        with patch.object(panel,'ThreadingHTTPServer',side_effect=local_only):
            direct=panel.server(self.app,0)
        with direct:
            thread=threading.Thread(target=direct.serve_forever,daemon=True)
            thread.start()
            try:
                self.port=direct.server_port
                public='192.0.2.1:'+str(self.port)
                tunnel='127.0.0.1:'+str(self.port)
                login={'password':self.cfg['PANEL_PASSWORD']}
                for host in (public,tunnel):
                    self.headers.update(Host=host,Origin='http://'+host)
                    self.assertEqual(self.req('/')[0].status,200)
                    self.assertEqual(self.req('/api/login',login)[0].status,200)
                for host,origin in ((public,tunnel),('other.example','other.example'),(tunnel,public)):
                    self.headers.update(Host=host,Origin='http://'+origin)
                    self.assertEqual(self.req('/api/login',login)[0].status,403)
            finally:
                direct.shutdown();thread.join()

    def test_head_prefix(self):
        base='/'+self.cfg['PANEL_PREFIX']
        for path,code in [('/',404),('/wrong/',404),(base,301),(base+'/',200)]:
            with self.subTest(code=code):
                con=http.client.HTTPConnection('127.0.0.1',self.port,timeout=3)
                con.request('HEAD',path)
                response=con.getresponse()
                self.assertEqual((response.status,response.read()),(code,b''))
                con.close()

    def test_prefix_gate(self):
        prefix='/'+self.cfg['PANEL_PREFIX']
        for path in ('/', '/app.js','/style.css','/favicon.svg','/api/status','/other/',prefix+'X/',
                     prefix+'X/api/status','/other'+prefix+'/',prefix+'%2Fapp.js'):
            r,data=self.req(path,raw=True)
            self.assertEqual((r.status,data),(404,b''),path)
            self.assertIsNone(r.getheader('Location'))
        for path in ('/api/login','/api/search','/api/audit','/api/action','/api/client','/api/import','/api/logout'):
            r,_=self.req(path,{'password':self.cfg['PANEL_PASSWORD']},raw=True)
            self.assertEqual(r.status,404)
        self.assertFalse(self.app.sessions)
        r,_=self.req(prefix,raw=True)
        self.assertEqual((r.status,r.getheader('Location')),(301,prefix+'/'))
        for path in ('/','/app.js','/style.css','/favicon.svg'):
            self.assertEqual(self.req(path)[0].status,200)

    def test_login_messages(self):
        for attempt in range(9):
            response,data=self.req('/api/login',{'password':'wrong'})
            self.assertEqual(response.status,401 if attempt<8 else 429)
            self.assertIn('密码不正确' if attempt<8 else '1 分钟',json.loads(data)['error'])

    def test_operation_messages(self):
        for error,hint in [(subprocess.CalledProcessError(7,'private-dump'),'退出码 7'),
                           (subprocess.TimeoutExpired('private-dump',10),'超时'),
                           (PermissionError('private-dump'),'权限不足'),
                           (RuntimeError('请检查 private-dump'),'内部错误'),
                           (panel.PanelInputError('仅可重启运行中的 VPN'),'仅可重启')]:
            with patch.object(s,'control',side_effect=error),patch('builtins.print') as log:
                self.assertEqual(self.app.operate('restart',{})[0],202)
                self.assertTrue(self.app.action_lock.acquire(timeout=2))
                self.app.action_lock.release()
                result=history.paginate(self.app.store,{},audit=True)['rows'][0][2]
                self.assertIn(hint,result)
                self.assertNotIn('private-dump',result+str(log.call_args_list))
        stop=Mock()
        stop.is_set.side_effect=[False,True]
        with patch.object(s,'installed',side_effect=PermissionError('private-dump')):
            m.collect(self.app.store,stop)
        self.assertIn('权限不足',self.app.store.error)
        self.assertNotIn('private-dump',self.app.store.error)

    def test_api_explanations(self):
        r,b=self.req('/api/login',{'password':self.cfg['PANEL_PASSWORD']})
        self.headers.update({'Cookie':r.getheader('Set-Cookie').split(';')[0],'X-CSRF':json.loads(b)['csrf']})
        for path,body,code,reason in [('/api/ip',None,400,'来源 IP'),('/api/ip?ip=invalid',None,400,'来源 IP'),
                ('/api/missing',None,404,'接口'),('/api/ips',[],400,'请求数据'),
                ('/api/search',{'ip':'invalid'},400,'来源 IP'),('/api/ips',{'q':'a'*2100},413,'过大')]:
            response,data=self.req(path,body)
            self.assertEqual(response.status,code)
            self.assertEqual(response.getheader('X-Panel-Error'),'1')
            self.assertIn(reason,json.loads(data)['error'])
        for failure,hint in [(sqlite3.OperationalError('private-dump'),'数据库'),(RuntimeError('private-dump'),'内部错误'),(ValueError('请检查 private-dump'),'内部错误')]:
            with patch.object(self.app.store,'snapshot',side_effect=failure):
                response,data=self.req('/api/ip?ip=192.0.2.17')
                self.assertEqual(response.status,500)
                self.assertNotIn(b'private-dump',data)
                self.assertIn(hint,json.loads(data)['error'])
        self.assertEqual(self.req('/api/ip?ip=192.0.2.17')[0].status,200)

    def test_boundaries(self):
        self.assertEqual(self.req('/api/status')[0].status,401)
        self.assertEqual(self.req('/api/ips',{})[0].status,401)
        r,b=self.req('/api/login',{'password':self.cfg['PANEL_PASSWORD']})
        self.assertEqual(r.status,200)
        self.assertIn('Path=/'+self.cfg['PANEL_PREFIX']+'/;',r.getheader('Set-Cookie'))
        self.headers['Cookie']=r.getheader('Set-Cookie').split(';')[0]
        self.assertEqual(self.req('/.env')[0].status,404)
        self.assertEqual(self.req('/api/status',raw=True)[0].status,404)
        self.assertEqual(self.req('/api/status')[0].status,200)
        self.assertNotIn(self.cfg['PANEL_PASSWORD'].encode(),self.req('/api/status')[1])
        self.assertEqual(self.req('/api/action',{'action':'pause'})[0].status,403)
        self.assertEqual(self.req('/api/audit',{})[0].status,403)
        self.assertEqual(self.req('/api/ips',{})[0].status,403)
        self.assertTrue({'ips','live','limits'}.isdisjoint(json.loads(self.req('/api/status')[1])))
        self.headers['X-CSRF']=json.loads(b)['csrf']
        self.assertEqual(json.loads(self.req('/api/ips',{})[1])['size'],10)
        self.assertEqual(self.req('/api/ips',{'size':500})[0].status,400)
        self.assertEqual(json.loads(self.req('/api/audit',{})[1])['size'],5)
        self.assertEqual(self.req('/api/audit',{'size':500})[0].status,400)
        self.assertEqual(self.req('/api/search',{'port':'70000'})[0].status,400)
        self.assertEqual(self.req('/api/ip-limit',{})[0].status,403)
        self.assertEqual(self.req('/api/client',{})[0].status,403)
        with patch.object(s,'client_file',return_value=b'example') as export:
            r,raw=self.req('/api/client',{'password':self.cfg['PANEL_PASSWORD']})
            self.assertEqual((r.status,raw),(200,b'example'))
            self.assertIn('clash.yaml',r.getheader('Content-Disposition'))
            self.assertEqual(self.req('/api/client',{'password':self.cfg['PANEL_PASSWORD']},raw=True)[0].status,404)
            export.assert_called_once_with(self.cfg['SERVER_IP'])
        for action in ['run','uninstall','install','log-on']:
            self.assertEqual(self.req('/api/action',{'action':action})[0].status,403)
        self.assertEqual(self.req('/api/action',{'action':'uninstall','password':self.cfg['PANEL_PASSWORD']})[0].status,400)
        out,_=self.req('/api/logout',{})
        self.assertIn('Path=/'+self.cfg['PANEL_PREFIX']+'/;',out.getheader('Set-Cookie'))
        self.assertIn('Max-Age=0',out.getheader('Set-Cookie'))
        self.assertEqual(self.req('/api/status')[0].status,401)
        self.headers['Origin']='http://example.com'
        self.assertEqual(self.req('/api/action',{'action':'pause'})[0].status,403)
        self.headers['Host']='example.com'
        self.assertEqual(self.req('/api/status')[0].status,403)

if __name__=='__main__':
    unittest.main(verbosity=2)
