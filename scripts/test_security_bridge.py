import unittest
from unittest.mock import MagicMock, patch
from backend.streams import _dispatch_security_bridge


class SecurityBridgeTests(unittest.TestCase):
    def test_successful_bridge_acknowledgement_is_read_before_close(self):
        response = MagicMock()
        response.read.return_value = b'{"action":"recorded"}'
        with patch('backend.streams.urllib.request.urlopen') as opened, patch('backend.streams.threading.Thread') as thread, patch('security_portal.store.bridge_service_key', return_value='test-key'):
            opened.return_value.__enter__.return_value = response
            thread.return_value.start.side_effect = lambda: thread.call_args.kwargs['target']()
            _dispatch_security_bridge({'cameraId': 'CAM-01'})
            response.read.assert_called_once_with()
            opened.return_value.__exit__.assert_called_once()
