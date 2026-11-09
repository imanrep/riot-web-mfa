import unittest
from unittest.mock import Mock, patch

from app.riot import qr_location


class RiotLocationTests(unittest.TestCase):
    @patch("app.riot.requests.get")
    def test_formats_city_and_country(self, get):
        response = Mock()
        response.json.return_value = {
            "address": {"city": "Jakarta", "country": "Indonesia"}
        }
        get.return_value = response
        info = {
            "request": {
                "geolocation": {"lat": "-6.21462", "lon": "106.84513"}
            }
        }

        self.assertEqual(qr_location(info), "Jakarta, Indonesia")
        response.raise_for_status.assert_called_once()

    def test_unknown_when_coordinates_are_missing(self):
        self.assertEqual(qr_location({}), "Unknown location")


if __name__ == "__main__":
    unittest.main()
