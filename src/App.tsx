import React, { useEffect, useState, useRef } from 'react';
import { Lock, Send, ShieldCheck, Timer, LogOut } from 'lucide-react';
import { supabase, isConfigured } from './lib/supabase';
import {
  deriveRoomKeyFromPassphrase,
  encryptMessage,
  decryptMessage,
  generateIdentityKeyPair,
  exportPublicKey,
  computeFingerprint,
} from './lib/crypto';

interface ChatMessage {
  id: string;
  text: string;
  senderPubKey: string;
  isMine: boolean;
  timestamp: string;
  ttlSeconds: number;
}

export default function App() {
  const [roomId, setRoomId] = useState('guptik-lobby');
  const [passphrase, setPassphrase] = useState('');
  const [joined, setJoined] = useState(false);

  const [myPubKey, setMyPubKey] = useState('');
  const [fingerprint, setFingerprint] = useState('');
  const [roomKey, setRoomKey] = useState<CryptoKey | null>(null);

  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [input, setInput] = useState('');
  const [ttl, setTtl] = useState(0);
  const [status, setStatus] = useState('');

  const bottomRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages]);

  const handleJoin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!roomId.trim() || !passphrase.trim()) return;

    const pair = await generateIdentityKeyPair();
    const pubB64 = await exportPublicKey(pair.publicKey);
    const derived = await deriveRoomKeyFromPassphrase(passphrase.trim(), roomId.trim());
    const fp = await computeFingerprint(`${roomId}:${passphrase}`);

    setMyPubKey(pubB64);
    setRoomKey(derived);
    setFingerprint(fp);
    setMessages([]);
    setJoined(true);
    setStatus(isConfigured ? 'Connected (Blind Relay)' : 'Local Demo Mode (No API keys)');
  };

  useEffect(() => {
    if (!joined || !roomKey || !supabase) return;
    const client = supabase;

    const channel = supabase
      .channel(`room:${roomId}`)
      .on(
        'postgres_changes',
        {
          event: 'INSERT',
          schema: 'public',
          table: 'encrypted_messages',
          filter: `room_id=eq.${roomId}`,
        },
        async (payload) => {
          const row = payload.new as {
            id: string;
            sender_pub_key: string;
            ciphertext: string;
            iv: string;
            ttl_seconds: number;
            created_at: string;
          };

          try {
            const plaintext = await decryptMessage(roomKey, row.ciphertext, row.iv);
            const msg: ChatMessage = {
              id: row.id,
              text: plaintext,
              senderPubKey: row.sender_pub_key,
              isMine: row.sender_pub_key === myPubKey,
              timestamp: new Date(row.created_at).toLocaleTimeString([], {
                hour: '2-digit',
                minute: '2-digit',
              }),
              ttlSeconds: row.ttl_seconds,
            };

            setMessages((prev) => (prev.some((m) => m.id === msg.id) ? prev : [...prev, msg]));

            if (row.ttl_seconds > 0) {
              setTimeout(() => {
                setMessages((prev) => prev.filter((m) => m.id !== msg.id));
              }, row.ttl_seconds * 1000);
            }
          } catch {
            // Different passphrase
          }
        }
      )
      .subscribe();

    return () => {
      client.removeChannel(channel);
    };
  }, [joined, roomKey, roomId, myPubKey]);

  const sendMessage = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!input.trim() || !roomKey) return;

    const text = input.trim();
    setInput('');

    const { ciphertext, iv } = await encryptMessage(roomKey, text);

    if (supabase) {
      await supabase.from('encrypted_messages').insert({
        room_id: roomId,
        sender_pub_key: myPubKey,
        ciphertext,
        iv,
        ttl_seconds: ttl,
      });
    } else {
      const id = crypto.randomUUID();
      setMessages((prev) => [
        ...prev,
        {
          id,
          text,
          senderPubKey: myPubKey,
          isMine: true,
          timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
          ttlSeconds: ttl,
        },
      ]);
      if (ttl > 0) {
        setTimeout(() => {
          setMessages((prev) => prev.filter((m) => m.id !== id));
        }, ttl * 1000);
      }
    }
  };

  if (!joined) {
    return (
      <div className="min-h-screen bg-black text-neutral-100 flex items-center justify-center p-4">
        <form
          onSubmit={handleJoin}
          className="w-full max-w-sm bg-neutral-950 border border-neutral-800 rounded-3xl p-6 space-y-5 shadow-2xl"
        >
          <div className="flex flex-col items-center text-center space-y-2">
            <div className="w-12 h-12 rounded-2xl bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
              <Lock className="w-6 h-6" />
            </div>
            <h1 className="text-2xl font-semibold tracking-tight">GUPTIK</h1>
            <p className="text-xs text-neutral-400">
              Zero-knowledge E2EE chat. Your passphrase never leaves this device.
            </p>
          </div>

          <div className="space-y-3">
            <div>
              <label className="text-xs text-neutral-400 block mb-1">Room ID</label>
              <input
                type="text"
                value={roomId}
                onChange={(e) => setRoomId(e.target.value)}
                className="w-full bg-neutral-900 border border-neutral-800 rounded-xl px-3.5 py-2.5 text-sm focus:outline-none focus:border-emerald-500"
                required
              />
            </div>
            <div>
              <label className="text-xs text-neutral-400 block mb-1">Shared Passphrase</label>
              <input
                type="password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Both users enter the same secret"
                className="w-full bg-neutral-900 border border-neutral-800 rounded-xl px-3.5 py-2.5 text-sm focus:outline-none focus:border-emerald-500"
                required
              />
            </div>
          </div>

          <button
            type="submit"
            className="w-full bg-emerald-500 hover:bg-emerald-400 text-black font-semibold py-2.5 rounded-xl text-sm transition"
          >
            Enter Encrypted Room
          </button>
        </form>
      </div>
    );
  }

  return (
    <div className="flex flex-col h-screen bg-black text-neutral-100">
      <header className="px-4 py-3 border-b border-neutral-800/80 bg-neutral-950/90 backdrop-blur flex items-center justify-between">
        <div>
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <span className="font-semibold text-sm tracking-wide">{roomId}</span>
          </div>
          <p className="text-[11px] text-neutral-400 font-mono mt-0.5">
            Key ID: {fingerprint} · {status}
          </p>
        </div>
        <button
          onClick={() => setJoined(false)}
          className="p-2 rounded-xl text-neutral-400 hover:text-white hover:bg-neutral-800 transition"
          title="Lock & Exit"
        >
          <LogOut className="w-4 h-4" />
        </button>
      </header>

      <main className="flex-1 overflow-y-auto p-4 space-y-2.5">
        {messages.length === 0 && (
          <div className="text-center text-xs text-neutral-500 mt-16">
            Messages are encrypted locally with AES-256-GCM before leaving your device.
          </div>
        )}
        {messages.map((msg) => (
          <div
            key={msg.id}
            className={`max-w-[80%] px-3.5 py-2.5 rounded-2xl text-sm shadow ${
              msg.isMine
                ? 'ml-auto bg-emerald-600 text-white rounded-br-sm'
                : 'mr-auto bg-neutral-800 text-neutral-100 rounded-bl-sm'
            }`}
          >
            <p className="break-words">{msg.text}</p>
            <div className="flex items-center justify-end gap-1.5 mt-1 text-[10px] opacity-70">
              {msg.ttlSeconds > 0 && <span>{msg.ttlSeconds}s</span>}
              <span>{msg.timestamp}</span>
            </div>
          </div>
        ))}
        <div ref={bottomRef} />
      </main>

      <form
        onSubmit={sendMessage}
        className="p-3 border-t border-neutral-800 bg-neutral-950 flex items-center gap-2"
      >
        <button
          type="button"
          onClick={() => setTtl((t) => (t === 0 ? 10 : t === 10 ? 30 : 0))}
          className={`flex items-center gap-1 px-2.5 py-2 rounded-xl text-xs border transition ${
            ttl > 0
              ? 'border-amber-500/50 text-amber-400 bg-amber-500/10'
              : 'border-neutral-800 text-neutral-400 hover:text-neutral-200'
          }`}
          title="Self-destruct timer"
        >
          <Timer className="w-3.5 h-3.5" />
          <span>{ttl > 0 ? `${ttl}s` : 'Off'}</span>
        </button>

        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Encrypted message..."
          className="flex-1 bg-neutral-900 border border-neutral-800 rounded-full px-4 py-2 text-sm focus:outline-none focus:border-emerald-500"
        />

        <button
          type="submit"
          className="bg-emerald-500 hover:bg-emerald-400 text-black p-2.5 rounded-full transition"
        >
          <Send className="w-4 h-4" />
        </button>
      </form>
    </div>
  );
}

