import json, unittest
from pathlib import Path
from unittest.mock import patch
import engine

BEFORE=(engine.ROOT/'data/demo_before.txt').read_text()
AFTER=(engine.ROOT/'data/demo_after.txt').read_text()

class ParserTests(unittest.TestCase):
    def test_demo(self):
        s=engine.parse_scan(BEFORE)
        self.assertEqual(len(s['modules']),5)
        self.assertEqual([f['code'] for f in s['faults']],['16686','00532','00532','01218','01314'])
        self.assertEqual(s['faults'][0]['sae'],['P0302'])
        self.assertEqual(s['faults'][0]['priority'],2)
        self.assertTrue(s['faults'][3]['safety_related'])
        self.assertEqual(s['mileage'],214000)
    def test_comparison(self):
        d=engine.compare(engine.parse_scan(BEFORE),engine.parse_scan(AFTER))
        self.assertEqual((len(d['new']),len(d['persistent']),len(d['not_seen']),len(d['unverified'])),(0,2,3,0))
    def test_missing_module(self):
        d=engine.compare(engine.parse_scan(BEFORE),engine.parse_scan('Address 01: Engine\nNo fault code found.'))
        self.assertEqual(len(d['unverified']),3)
    def test_russian(self):
        s=engine.parse_scan('Пробег: 123000km\nАдрес 15: Подушки безопасности\n1 неисправность:\n01218 - Пиропатрон\n            001 - Превышен верхний предел - Непостоянно\n            Приоритет неисправности: 2')
        self.assertEqual(len(s['faults']),1);self.assertTrue(s['faults'][0]['intermittent']);self.assertEqual(s['faults'][0]['priority'],2)
    def test_uds(self):
        s=engine.parse_scan('Address 01: Engine (J623)\n1 Fault Found:\n  12345 - Engine fault\n          P0302 00 [00100000] - Misfire\n          Fault Priority: 2')
        self.assertEqual(len(s['faults']),1);self.assertEqual(s['faults'][0]['sae'],['P0302'])
    def test_unknown(self):
        s=engine.parse_scan('not an autoscan');self.assertTrue(s['warnings']);self.assertEqual(s['faults'],[])
    def test_redaction(self):
        vin='WVWZZZ1KZ6W000001';s=engine.parse_scan('VIN: '+vin+'\nAddress 01: Engine\nNo fault code found.')
        self.assertEqual(s['vin'],vin);self.assertNotIn(vin,s['raw'])
    def test_different_vin(self):
        with self.assertRaises(ValueError): engine.compare(engine.parse_scan('VIN: WVWZZZ1KZ6W000001\n'+BEFORE),engine.parse_scan('VIN: WVWZZZ1KZ6W000002\n'+AFTER))
    def test_clear(self):
        s=engine.parse_scan('Address 01: Engine\nNo fault code found.');self.assertFalse(s['warnings']);self.assertFalse(s['faults'])
    def test_unknown_module(self):
        self.assertTrue(engine.parse_scan('Address 01: Engine\nCannot be reached')['warnings'])

class IntegrationTests(unittest.TestCase):
    def fake(self,path,payload=None,timeout=10):
        if path=='/api/tags':return {'models':[{'name':'llama3.2:3b','size':2000,'details':{'family':'llama'}},{'name':'cloud:test','size':10}]}
        self.assertEqual(path,'/api/chat');self.assertEqual(payload['model'],'llama3.2:3b');self.assertFalse(payload['stream'])
        data=json.loads(payload['messages'][1]['content']);self.assertIn('F001',[f['id'] for f in data['faults']]);self.assertTrue(data['reference_notes'])
        return {'model':'llama3.2:3b','message':{'content':json.dumps({'summary':'TEST DOUBLE — not model output','findings':[{'title':'Test','explanation':'Test','evidence':['F001']}],'connections':[{'title':'Cause','explanation':'Test hypothesis','evidence':['F001']}],'plan':[{'title':'Check','explanation':'Test plan','evidence':['F001']}],'tools':[{'title':'VCDS','explanation':'Test tool','evidence':['F001']}],'solutions':[{'title':'Conditional repair','explanation':'Test solution','evidence':['F001']}],'uncertainties':['Test uncertainty']})},'eval_count':10}
    def test_api_contract(self):
        with patch('engine.ollama_request',side_effect=self.fake):
            self.assertEqual(len(engine.models()),1);self.assertEqual(engine.analyze(BEFORE,'llama3.2:3b')['output_tokens'],10)
    def test_incomplete_report_retried(self):
        count=0
        def fake(path,payload=None,timeout=10):
            nonlocal count
            r=self.fake(path,payload,timeout)
            if path=='/api/chat':
                count+=1
                if count==1:
                    d=json.loads(r['message']['content']);d['plan']=[];d['tools']=[];r['message']['content']=json.dumps(d)
            return r
        with patch('engine.ollama_request',side_effect=fake):
            r=engine.analyze(BEFORE,'llama3.2:3b')
            self.assertEqual(count,2);self.assertTrue(r['report']['plan']);self.assertTrue(r['report']['tools']);self.assertEqual(r['output_tokens'],20)
    def test_fallback_label(self):
        scan=engine.parse_scan('Address 16: Steering wheel\n1 Fault Found:\n00895 - Cruise Control Switch E45')
        report=engine.validate_report({'summary':'Incomplete','findings':[],'connections':[],'plan':[],'uncertainties':[]},{'F001'},strict=False)
        report=engine.complete_with_guidance(report,scan['faults'],[k for k in engine.KNOWLEDGE if k['id']=='K05'])
        self.assertTrue(all(report[k] for k in engine.REPORT_SECTIONS));self.assertIn('Довідкова підказка',report['connections'][0]['title'])
    def test_invalid_id(self):
        with self.assertRaises(ValueError):engine.validate_report({'summary':'x','findings':[{'title':'x','explanation':'x','evidence':['F999']}],'connections':[],'plan':[],'uncertainties':[]},{'F001'})
    def test_model_not_installed(self):
        with patch('engine.ollama_request',side_effect=self.fake):
            with self.assertRaises(ValueError):engine.analyze(BEFORE,'missing')
    def test_no_fake_fallback(self):
        with patch('engine.ollama_request',side_effect=RuntimeError('offline')):
            with self.assertRaises(RuntimeError):engine.analyze(BEFORE,'llama3.2:3b')

if __name__=='__main__':unittest.main()
