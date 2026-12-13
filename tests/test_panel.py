"""回归测试使用内存数据库和替身，绝不对真实 VPN 调用安装、卸载或停止。"""
import hashlib, http.client, json, os, subprocess, sys, threading, time, unittest
from pathlib import Path, PurePosixPath
from unittest.mock import patch, Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import deploy
from src import monitor as m, panel, service as s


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
        self.assertEqual(self.db.snapshot(now=1008)['ips'][0][1:4],(12,19,2))
        self.db.prev=None
        self.db.sample(1010,{self.key:(400,500,1)}, {})
        self.assertEqual(self.db.snapshot(now=1010)['ips'][0][1:3],(12,19))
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
            self.assertIn(action,('start','stop'))
            state['active']=action=='start'
        with patch.object(s,'installed',return_value=True),patch.object(s,'PAUSE') as marker,patch.object(s,'atomic',side_effect=lambda *a:state.update(paused=True)),patch.object(s,'status',side_effect=lambda:{'ActiveState':'active' if state['active'] else 'inactive'}),patch.object(s,'ctl',side_effect=ctl) as calls,patch.object(s,'execute_script') as scripts:
            marker.exists.side_effect=lambda:state['paused']
            marker.unlink.side_effect=lambda **kw:state.update(paused=False)
            s.set_paused(True)
            s.boot()
            self.assertEqual(state,dict(active=False,paused=True))
            self.assertEqual(calls.call_count,1)
            s.set_paused(False)
            self.assertEqual(state,dict(active=True,paused=False))
            state.update(active=False)
            s.boot()
            self.assertTrue(state['active'])
            scripts.assert_not_called()
    def test_binding(self):
        self.assertIn('BindsTo=vpn-panel.service\nAfter=vpn-panel.service',s.DROP_TEXT)
        self.assertIn('ConditionPathExists=!'+str(s.PAUSE),s.DROP_TEXT)
        unit=deploy.unit(PurePosixPath('/opt/panel copy'))
        self.assertNotIn('uninstall',unit+s.DROP_TEXT)
        self.assertIn('"/opt/panel copy/src/panel.py"',unit)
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


class Http(unittest.TestCase):
    def setUp(self):
        self.cfg={'PANEL_PASSWORD':'test_password_not_a_real_secret','SERVER_IP':'192.0.2.1'}
        self.app=panel.App(self.cfg,m.Store(':memory:'))
        self.server=panel.server(self.app,0)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.port=self.server.server_port
        self.headers={'Origin':'http://127.0.0.1:'+str(self.port),'Content-Type':'application/json'}
    def req(self,path,body=None):
        con=http.client.HTTPConnection('127.0.0.1',self.port,timeout=3)
        con.request('GET' if body is None else 'POST',path,None if body is None else json.dumps(body),self.headers)
        r=con.getresponse();data=r.read();con.close()
        return r,data
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join();self.app.store.db.close()
    def test_boundaries(self):
        self.assertEqual(self.req('/api/status')[0].status,401)
        r,b=self.req('/api/login',{'password':self.cfg['PANEL_PASSWORD']})
        self.assertEqual(r.status,200)
        self.headers['Cookie']=r.getheader('Set-Cookie').split(';')[0]
        self.assertEqual(self.req('/.env')[0].status,404)
        self.assertNotIn(self.cfg['PANEL_PASSWORD'].encode(),self.req('/api/status')[1])
        self.assertEqual(self.req('/api/action',{'action':'pause'})[0].status,403)
        self.headers['X-CSRF']=json.loads(b)['csrf']
        self.assertEqual(self.req('/api/client',{})[0].status,403)
        with patch.object(s,'client_file',return_value=b'example') as export:
            r,raw=self.req('/api/client',{'password':self.cfg['PANEL_PASSWORD']})
            self.assertEqual((r.status,raw),(200,b'example'))
            self.assertIn('clash.yaml',r.getheader('Content-Disposition'))
            export.assert_called_once_with(self.cfg['SERVER_IP'])
        for action in ['run','uninstall','install','log-on']:
            self.assertEqual(self.req('/api/action',{'action':action})[0].status,403)
        self.assertEqual(self.req('/api/action',{'action':'uninstall','password':self.cfg['PANEL_PASSWORD']})[0].status,400)
        self.headers['Origin']='http://example.com'
        self.assertEqual(self.req('/api/action',{'action':'pause'})[0].status,403)
        self.headers['Host']='example.com'
        self.assertEqual(self.req('/api/status')[0].status,403)

if __name__=='__main__':
    unittest.main(verbosity=2)
