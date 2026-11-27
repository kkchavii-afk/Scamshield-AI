import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  Loader2,
  Mic,
  RotateCcw,
  Send,
  ShieldCheck,
  Square,
  User,
  X,
} from 'lucide-react';
import { getLanguageMeta, getUiCopy } from '../data/i18n';
import type { AssistantMessage, LanguageCode, ScanAnalysisResult } from '../types/scam';

interface AssistantViewProps {
  language: LanguageCode;
  attachedScan: ScanAnalysisResult | null;
  onClearAttachedScan: () => void;
}

function blobToBase64(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onloadend = () => {
      const result = typeof reader.result === 'string' ? reader.result : '';
      const commaIdx = result.indexOf(',');
      if (commaIdx === -1) {
        reject(new Error('Unable to encode audio recording.'));
        return;
      }
      resolve(result.slice(commaIdx + 1));
    };
    reader.onerror = () => reject(new Error('Failed to read audio recording.'));
    reader.readAsDataURL(blob);
  });
}

export function AssistantView({
  language,
  attachedScan,
  onClearAttachedScan,
}: AssistantViewProps) {
  const copy = getUiCopy(language);
  const langMeta = getLanguageMeta(language);

  const [messages, setMessages] = useState<AssistantMessage[]>([]);
  const [draft, setDraft] = useState('');
  const [isSending, setIsSending] = useState(false);
  const [isRecording, setIsRecording] = useState(false);
  const [isTranscribing, setIsTranscribing] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const scrollRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const audioChunksRef = useRef<Blob[]>([]);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, isSending]);

  useEffect(() => {
    return () => {
      if (mediaRecorderRef.current && mediaRecorderRef.current.state !== 'inactive') {
        mediaRecorderRef.current.stop();
      }
      if (streamRef.current) {
        streamRef.current.getTracks().forEach((track) => track.stop());
      }
    };
  }, []);

  const stopTracks = () => {
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((track) => track.stop());
      streamRef.current = null;
    }
  };

  const transcribeRecording = async (blob: Blob, mimeType: string) => {
    setIsTranscribing(true);
    setErrorMessage(null);

    try {
      const audioBase64 = await blobToBase64(blob);
      const response = await fetch('/api/assistant/transcribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          audioBase64,
          mimeType: mimeType || 'audio/webm',
          language,
        }),
      });

      const data = (await response.json()) as { text?: string; error?: string };
      if (!response.ok || !data.text) {
        setErrorMessage(data.error || 'Could not transcribe voice input. Please try again.');
        return;
      }

      setDraft((prev) => (prev.trim() ? `${prev.trim()} ${data.text}` : data.text!));
      window.setTimeout(() => inputRef.current?.focus(), 30);
    } catch {
      setErrorMessage('Network error while transcribing your voice question.');
    } finally {
      setIsTranscribing(false);
    }
  };

  const handleToggleMicrophone = async () => {
    if (isTranscribing || isSending) return;

    if (isRecording) {
      if (mediaRecorderRef.current && mediaRecorderRef.current.state !== 'inactive') {
        mediaRecorderRef.current.stop();
      }
      setIsRecording(false);
      return;
    }

    if (
      typeof navigator === 'undefined' ||
      !navigator.mediaDevices?.getUserMedia ||
      typeof MediaRecorder === 'undefined'
    ) {
      setErrorMessage('Microphone recording is not supported in this browser.');
      return;
    }

    setErrorMessage(null);
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      streamRef.current = stream;
      audioChunksRef.current = [];

      const candidateMimes = [
        'audio/webm;codecs=opus',
        'audio/webm',
        'audio/mp4',
        'audio/ogg;codecs=opus',
        'audio/ogg',
      ];
      const supportedMime =
        candidateMimes.find((m) => MediaRecorder.isTypeSupported(m)) || '';

      const recorder = supportedMime
        ? new MediaRecorder(stream, { mimeType: supportedMime })
        : new MediaRecorder(stream);

      mediaRecorderRef.current = recorder;

      recorder.ondataavailable = (event) => {
        if (event.data && event.data.size > 0) {
          audioChunksRef.current.push(event.data);
        }
      };

      recorder.onstop = () => {
        const finalMime = recorder.mimeType || supportedMime || 'audio/webm';
        const blob = new Blob(audioChunksRef.current, { type: finalMime });
        audioChunksRef.current = [];
        stopTracks();
        setIsRecording(false);
        if (blob.size > 0) {
          void transcribeRecording(blob, finalMime);
        }
      };

      recorder.onerror = () => {
        stopTracks();
        setIsRecording(false);
        setErrorMessage('Microphone recording failed. Please check audio permissions.');
      };

      recorder.start();
      setIsRecording(true);
    } catch {
      stopTracks();
      setIsRecording(false);
      setErrorMessage(
        'Microphone access was denied or unavailable. Please allow microphone permission to speak your question.'
      );
    }
  };

  const buildScanContext = (): string | undefined => {
    if (!attachedScan) return undefined;
    return [
      `Mode: ${attachedScan.mode}`,
      `Classification: ${attachedScan.classification} (Risk ${attachedScan.riskScore}/100)`,
      `Spam Category: ${attachedScan.spamAssessment?.spamCategory ?? 'Not Spam'} (${attachedScan.spamAssessment?.spamScore ?? 0}/100)`,
      `Summary: ${attachedScan.headline}`,
      `Submitted Input: ${attachedScan.input.slice(0, 600)}`,
    ].join('\n');
  };

  const sendMessage = async (textToSend: string) => {
    const trimmed = textToSend.trim();
    if (!trimmed || isSending) return;

    const userMsg: AssistantMessage = {
      id: `${Date.now()}-u`,
      role: 'user',
      text: trimmed,
      timestamp: new Date().toISOString(),
    };

    const nextHistory = [...messages, userMsg];
    setMessages(nextHistory);
    setDraft('');
    setIsSending(true);
    setErrorMessage(null);

    try {
      const response = await fetch('/api/assistant', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          messages: nextHistory.map((m) => ({ role: m.role, text: m.text })),
          language,
          scanContext: buildScanContext(),
        }),
      });

      const data = (await response.json()) as { reply?: string; error?: string };
      if (!response.ok || !data.reply) {
        setErrorMessage(data.error || 'Could not reach the AI Safety Assistant right now.');
        return;
      }

      const assistantMsg: AssistantMessage = {
        id: `${Date.now()}-a`,
        role: 'assistant',
        text: data.reply,
        timestamp: new Date().toISOString(),
      };
      setMessages((prev) => [...prev, assistantMsg]);
    } catch {
      setErrorMessage('Network error while contacting the AI Safety Assistant.');
    } finally {
      setIsSending(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">{copy.assistantTitle}</h1>
          <p className="text-sm text-slate-400 mt-1">{copy.assistantSubtitle}</p>
        </div>

        <div className="flex items-center gap-3">
          <span className="text-xs text-slate-400">
            {copy.languageLabel}:{' '}
            <span className="text-slate-200 font-medium">{langMeta.nativeName}</span>
          </span>
          {messages.length > 0 && (
            <button
              type="button"
              onClick={() => {
                setMessages([]);
                setErrorMessage(null);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 text-xs font-medium text-slate-300 hover:bg-slate-800 cursor-pointer whitespace-nowrap shrink-0"
            >
              <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{copy.clearChat}</span>
            </button>
          )}
        </div>
      </div>

      {/* Attached Scan Context */}
      {attachedScan && (
        <div className="rounded-xl border border-cyan-500/35 bg-cyan-500/10 px-4 py-3 flex items-center justify-between gap-4">
          <div className="min-w-0">
            <p className="text-xs font-semibold text-cyan-300">
              {copy.classificationLabels[attachedScan.classification]} ({attachedScan.riskScore}/100)
            </p>
            <p className="text-xs text-slate-300 truncate mt-0.5">{attachedScan.headline}</p>
          </div>
          <button
            type="button"
            onClick={onClearAttachedScan}
            aria-label="Detach scan context"
            className="p-1.5 rounded-md text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Chat Container */}
      <section className="rounded-2xl border border-slate-700/70 bg-[#0A1224]/85 cyber-glass-panel flex flex-col h-[560px]">
        <div className="px-5 py-3 border-b border-slate-800/80 flex items-center gap-2 text-xs text-emerald-400/90">
          <ShieldCheck className="w-4 h-4 shrink-0" aria-hidden="true" />
          <span>{copy.assistantSafetyStrip}</span>
        </div>

        <div ref={scrollRef} className="flex-1 overflow-y-auto p-5 space-y-4">
          {messages.length === 0 ? (
            <div className="h-full flex flex-col justify-center items-center text-center max-w-xl mx-auto space-y-5">
              <div className="w-12 h-12 rounded-xl bg-cyan-500/15 border border-cyan-400/30 flex items-center justify-center">
                <Bot className="w-6 h-6 text-cyan-300" aria-hidden="true" />
              </div>
              <div className="space-y-1.5">
                <h2 className="text-lg font-semibold text-slate-100">{copy.assistantEmptyTitle}</h2>
                <p className="text-sm text-slate-400 leading-relaxed">{copy.assistantEmptyDesc}</p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 w-full text-left pt-2">
                {copy.quickPrompts.map((q, idx) => (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => sendMessage(q)}
                    className="p-3 rounded-xl border border-slate-800 bg-[#050A17]/90 text-xs text-slate-300 hover:border-cyan-400/40 hover:text-slate-100 transition-colors cursor-pointer leading-relaxed"
                  >
                    {q}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            messages.map((msg) => {
              const isUser = msg.role === 'user';
              return (
                <div
                  key={msg.id}
                  className={`flex items-start gap-3 ${isUser ? 'justify-end' : 'justify-start'}`}
                >
                  {!isUser && (
                    <div className="w-8 h-8 rounded-lg bg-cyan-500/20 border border-cyan-400/30 flex items-center justify-center shrink-0 mt-0.5">
                      <Bot className="w-4 h-4 text-cyan-300" aria-hidden="true" />
                    </div>
                  )}

                  <div
                    className={`max-w-[82%] rounded-xl px-4 py-3 text-sm leading-relaxed whitespace-pre-wrap ${
                      isUser
                        ? 'bg-gradient-to-r from-blue-600 to-cyan-600 text-white'
                        : 'bg-[#050A17]/90 border border-slate-800 text-slate-200'
                    }`}
                  >
                    {msg.text}
                  </div>

                  {isUser && (
                    <div className="w-8 h-8 rounded-lg bg-slate-800 border border-slate-700 flex items-center justify-center shrink-0 mt-0.5">
                      <User className="w-4 h-4 text-slate-300" aria-hidden="true" />
                    </div>
                  )}
                </div>
              );
            })
          )}

          {isSending && (
            <div className="flex items-start gap-3">
              <div className="w-8 h-8 rounded-lg bg-cyan-500/20 border border-cyan-400/30 flex items-center justify-center shrink-0">
                <Bot className="w-4 h-4 text-cyan-300" aria-hidden="true" />
              </div>
              <div className="rounded-xl px-4 py-3 bg-[#050A17]/90 border border-slate-800 text-sm text-slate-400 flex items-center gap-2">
                <Loader2 className="w-4 h-4 animate-spin text-cyan-400" aria-hidden="true" />
                <span>{copy.thinkingLabel}</span>
              </div>
            </div>
          )}
        </div>

        {errorMessage && (
          <div className="mx-5 mb-3 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 flex items-center gap-2 text-xs text-rose-200">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" aria-hidden="true" />
            <span>{errorMessage}</span>
          </div>
        )}

        <form
          onSubmit={(e) => {
            e.preventDefault();
            sendMessage(draft);
          }}
          className="p-4 border-t border-slate-800/80 flex items-center gap-2.5"
        >
          <button
            type="button"
            onClick={() => void handleToggleMicrophone()}
            disabled={isTranscribing || isSending}
            aria-label={isRecording ? copy.micStopLabel : copy.micStartLabel}
            title={isRecording ? copy.micStopLabel : copy.micStartLabel}
            className={`inline-flex items-center gap-1.5 px-3 py-2.5 rounded-xl border text-xs sm:text-sm font-medium transition-all whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-45 ${
              isRecording
                ? 'border-rose-500/60 bg-rose-600/25 text-rose-200 hover:bg-rose-600/35'
                : 'border-slate-700 bg-[#050A17]/90 text-slate-200 hover:border-cyan-400/50 hover:text-cyan-200'
            }`}
          >
            {isTranscribing ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin text-cyan-300" aria-hidden="true" />
                <span className="hidden sm:inline">{copy.micTranscribingLabel}</span>
              </>
            ) : isRecording ? (
              <>
                <Square className="w-3.5 h-3.5 fill-rose-300 text-rose-300" aria-hidden="true" />
                <span className="hidden sm:inline">{copy.micStopLabel}</span>
              </>
            ) : (
              <>
                <Mic className="w-4 h-4 text-cyan-300" aria-hidden="true" />
                <span className="hidden sm:inline">{copy.micStartLabel}</span>
              </>
            )}
          </button>

          <input
            ref={inputRef}
            type="text"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            maxLength={4000}
            placeholder={
              isRecording
                ? copy.micStopLabel
                : isTranscribing
                  ? copy.micTranscribingLabel
                  : copy.assistantInputPlaceholder
            }
            aria-label={copy.assistantInputPlaceholder}
            className="flex-1 rounded-xl border border-slate-700/80 bg-[#050A17]/90 px-4 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400 min-w-0"
          />
          <button
            type="submit"
            disabled={isSending || isRecording || isTranscribing || !draft.trim()}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-600 text-sm font-semibold text-white hover:from-blue-500 hover:to-cyan-500 disabled:opacity-45 disabled:pointer-events-none transition-all whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Send className="w-4 h-4" aria-hidden="true" />
            <span>{copy.sendBtn}</span>
          </button>
        </form>
      </section>
    </div>
  );
}
