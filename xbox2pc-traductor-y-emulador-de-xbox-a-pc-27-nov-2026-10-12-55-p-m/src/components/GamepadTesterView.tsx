import React, { useEffect, useState } from 'react';
import { Gamepad2, Keyboard } from 'lucide-react';

interface GamepadSnapshot {
  id: string;
  index: number;
  buttons: boolean[];
  axes: number[];
}

const XBOX_BUTTON_LABELS = [
  'A',
  'B',
  'X',
  'Y',
  'LB',
  'RB',
  'LT',
  'RT',
  'View',
  'Menu',
  'L3',
  'R3',
  'D-Pad Arriba',
  'D-Pad Abajo',
  'D-Pad Izquierda',
  'D-Pad Derecha'
];

const DEFAULT_KEYBOARD_BINDINGS = [
  { xbox: 'Botón A (Confirmar)', pcKey: 'Espacio / Enter' },
  { xbox: 'Botón B (Atrás)', pcKey: 'Escape / Retroceso' },
  { xbox: 'Botón X (Acción)', pcKey: 'E / R' },
  { xbox: 'Botón Y (Secundario)', pcKey: 'Q / F' },
  { xbox: 'Stick Izquierdo (Mover)', pcKey: 'W A S D' },
  { xbox: 'Stick Derecho (Cámara)', pcKey: 'Ratón / Flechas' },
  { xbox: 'Gatillos LT / RT', pcKey: 'Clic Derecho / Clic Izquierdo' },
  { xbox: 'Menú / Start', pcKey: 'Tab / P' }
];

export const GamepadTesterView: React.FC = () => {
  const [gamepads, setGamepads] = useState<GamepadSnapshot[]>([]);
  const [activeKey, setActiveKey] = useState<string | null>(null);

  useEffect(() => {
    let rafId = 0;

    const pollGamepads = () => {
      if (typeof navigator !== 'undefined' && navigator.getGamepads) {
        const pads = navigator.getGamepads();
        const active: GamepadSnapshot[] = [];
        for (const pad of pads) {
          if (pad) {
            active.push({
              id: pad.id,
              index: pad.index,
              buttons: pad.buttons.map((b) => b.pressed),
              axes: pad.axes.map((a) => Number(a.toFixed(2)))
            });
          }
        }
        setGamepads(active);
      }
      rafId = requestAnimationFrame(pollGamepads);
    };

    rafId = requestAnimationFrame(pollGamepads);

    const onKeyDown = (e: KeyboardEvent) => setActiveKey(e.code);
    const onKeyUp = () => setActiveKey(null);
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('keyup', onKeyUp);

    return () => {
      cancelAnimationFrame(rafId);
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('keyup', onKeyUp);
    };
  }, []);

  const primaryPad = gamepads[0] ?? null;

  return (
    <section className="mx-auto max-w-6xl px-6 py-8">
      <div className="mb-8">
        <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
          Puente de mando Xbox a PC (XInput)
        </h1>
        <p className="mt-1.5 max-w-2xl text-sm text-slate-400">
          Comprueba tu mando conectado por USB o Bluetooth en tiempo real, o revisa el mapeo automático de teclado y ratón para juegos de consola.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-[#121820] p-6">
          <div className="flex items-center justify-between border-b border-slate-800 pb-4">
            <div className="flex items-center gap-2.5">
              <Gamepad2 className="h-5 w-5 text-emerald-400" />
              <h2 className="text-base font-semibold text-slate-100">Mando físico detectado</h2>
            </div>
            <span className="text-xs font-medium text-slate-400">
              {primaryPad ? 'Conectado' : 'Sin mando activo'}
            </span>
          </div>

          {primaryPad ? (
            <div className="mt-5 space-y-5">
              <div>
                <div className="text-xs text-slate-400">Dispositivo</div>
                <div className="mt-1 font-mono text-xs text-slate-200">{primaryPad.id}</div>
              </div>

              <div>
                <div className="mb-2 text-xs text-slate-400">Estado de botones</div>
                <div className="grid grid-cols-4 gap-2">
                  {XBOX_BUTTON_LABELS.map((label, idx) => {
                    const pressed = primaryPad.buttons[idx] ?? false;
                    return (
                      <div
                        key={label}
                        className={`rounded-lg border px-2.5 py-2 text-center text-xs font-medium transition-colors ${
                          pressed
                            ? 'border-emerald-500 bg-emerald-500/20 text-emerald-300'
                            : 'border-slate-800 bg-[#0B0F14] text-slate-400'
                        }`}
                      >
                        {label}
                      </div>
                    );
                  })}
                </div>
              </div>

              <div>
                <div className="mb-2 text-xs text-slate-400">Ejes analógicos</div>
                <div className="grid grid-cols-4 gap-2 font-mono text-xs tabular-nums">
                  {primaryPad.axes.slice(0, 4).map((val, idx) => (
                    <div key={idx} className="rounded-lg border border-slate-800 bg-[#0B0F14] px-3 py-2 text-slate-200">
                      Eje {idx}: {val}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <div className="mt-6 rounded-lg border border-slate-800 bg-[#0B0F14] p-6 text-center">
              <p className="text-sm text-slate-300">
                Conecta un mando de Xbox o PC y pulsa cualquier botón para activarlo.
              </p>
              <p className="mt-2 text-xs text-slate-500">
                Los navegadores detectan automáticamente mandos Xbox One, Xbox Series y Xbox 360 mediante Gamepad API / XInput.
              </p>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#121820] p-6">
          <div className="flex items-center justify-between border-b border-slate-800 pb-4">
            <div className="flex items-center gap-2.5">
              <Keyboard className="h-5 w-5 text-slate-300" />
              <h2 className="text-base font-semibold text-slate-100">Emulación en teclado de PC</h2>
            </div>
            <span className="font-mono text-xs text-emerald-400">
              {activeKey ? `Tecla: ${activeKey}` : 'Pulsa una tecla'}
            </span>
          </div>

          <div className="mt-4 divide-y divide-slate-800/80">
            {DEFAULT_KEYBOARD_BINDINGS.map((row) => (
              <div key={row.xbox} className="flex items-center justify-between py-2.5 text-sm">
                <span className="text-slate-300">{row.xbox}</span>
                <span className="font-mono text-xs text-emerald-400">{row.pcKey}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
};
