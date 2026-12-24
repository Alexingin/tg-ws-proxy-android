// Cloudflare Worker для TG WS Proxy: пересылает WebSocket в TCP до Telegram.
// Основа — код из Flowseal/tg-ws-proxy (docs/RU/CfWorker.md, MIT).
// Отличие: пускает только к адресам Telegram, поэтому чужой, узнавший адрес
// worker'а, не сможет ходить через него куда угодно.
import { connect } from "cloudflare:sockets";

// Сети Telegram (core.telegram.org/resources/cidr.txt и адреса tdlib).
const NETS = [
	["91.105.192.0", 23],
	["91.108.4.0", 22],
	["91.108.8.0", 22],
	["91.108.12.0", 22],
	["91.108.16.0", 22],
	["91.108.20.0", 22],
	["91.108.56.0", 22],
	["95.161.64.0", 20],
	["149.154.160.0", 20],
	["185.76.151.0", 24],
];
// Домены Telegram вместе с поддоменами — для мини-приложений.
const HOSTS = ["telegram.org", "t.me", "telegram.me", "telegra.ph", "telesco.pe", "cdn-telegram.org", "tg.dev"];

function ipToInt(ip) {
	const p = ip.split(".");
	if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || Number(x) > 255)) {
		return null;
	}
	return p.reduce((a, x) => a * 256 + Number(x), 0);
}

export function isAllowed(dst) {
	const host = (dst || "").toLowerCase();
	const ip = ipToInt(host);
	if (ip !== null) {
		return NETS.some(([net, bits]) => {
			const size = 2 ** (32 - bits);
			return Math.floor(ip / size) === Math.floor(ipToInt(net) / size);
		});
	}
	return HOSTS.some((h) => host === h || host.endsWith("." + h));
}

async function toBytes(data) {
	if (data instanceof ArrayBuffer) {
		return new Uint8Array(data);
	}
	if (typeof data === "string") {
		return new TextEncoder().encode(data);
	}
	if (data && typeof data.arrayBuffer === "function") {
		return new Uint8Array(await data.arrayBuffer());
	}
	return new Uint8Array();
}

export default {
	async fetch(request) {
		const url = new URL(request.url);
		if ((request.headers.get("Upgrade") || "").toLowerCase() !== "websocket") {
			return new Response("TG WS Proxy worker: OK\n", { status: url.pathname === "/" ? 200 : 426 });
		}
		if (url.pathname !== "/apiws") {
			return new Response("Not found", { status: 404 });
		}
		const dst = url.searchParams.get("dst");
		if (!isAllowed(dst)) {
			return new Response("Only Telegram addresses are allowed", { status: 403 });
		}

		const [client, server] = Object.values(new WebSocketPair());
		server.accept();
		server.binaryType = "arraybuffer";

		const socket = connect({ hostname: dst, port: 443 });
		const writer = socket.writable.getWriter();
		const closeAll = (code) => {
			try {
				server.close(code);
			} catch {}
			socket.close().catch(() => {});
		};

		// Очередь сохраняет порядок сообщений.
		let queue = Promise.resolve();
		server.addEventListener("message", (event) => {
			queue = queue
				.then(async () => writer.write(await toBytes(event.data)))
				.catch(() => closeAll(1011));
		});
		server.addEventListener("close", () => closeAll(1000));
		server.addEventListener("error", () => closeAll(1011));

		(async () => {
			const reader = socket.readable.getReader();
			try {
				for (;;) {
					const { value, done } = await reader.read();
					if (done) {
						break;
					}
					server.send(value);
				}
			} catch {}
			closeAll(1000);
		})();

		return new Response(null, { status: 101, webSocket: client });
	},
};
