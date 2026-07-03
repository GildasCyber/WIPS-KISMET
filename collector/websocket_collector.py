import json
import websocket


class KismetCollector:

    def __init__(self, ws_url):
        self.ws_url = ws_url
        self.ws = None

    def connect(self):

        self.ws = websocket.WebSocket()

        self.ws.connect(self.ws_url)

        self.ws.send(
            json.dumps({
                "SUBSCRIBE": "ALERT"
            })
        )

        print("[+] Connecté à Kismet EventBus")

    def receive(self):

        while True:

            raw = self.ws.recv()

            try:

                event = json.loads(raw)

                if "ALERT" in event:
                    yield event["ALERT"]

            except Exception as e:

                print(f"Erreur parsing : {e}")