import React, { useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { api, CustomRule } from '../../api';
import type { AdminTabContext } from './types';

interface RulesTabProps extends AdminTabContext {
  rules: CustomRule[];
  /** Reload rules + stats after a change. */
  onChanged: () => Promise<unknown>;
}

export default function RulesTab({ rules, onChanged, showToast, reportError }: RulesTabProps) {
  const [newRuleDomain, setNewRuleDomain] = useState('');
  const [newRuleType, setNewRuleType] = useState<'block' | 'allow'>('block');

  const handleAddRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newRuleDomain.trim()) return;
    try {
      await api.addRule(newRuleDomain.trim(), newRuleType);
      setNewRuleDomain('');
      await onChanged();
      showToast('Regel gespeichert');
    } catch (e) {
      reportError(e, 'Ungültige Domain');
    }
  };

  const handleDeleteRule = async (domain: string) => {
    try {
      await api.deleteRule(domain);
      await onChanged();
      showToast(`Regel für ${domain} entfernt`);
    } catch (e) {
      reportError(e, 'Regel konnte nicht entfernt werden.');
    }
  };

  return (
    <div className="space-y-6">
      <form
        onSubmit={handleAddRule}
        className="space-y-2 rounded-2xl border border-slate-800 bg-slate-900/60 p-4"
      >
        <div className="flex flex-wrap items-center gap-3">
          <label htmlFor="new-rule-domain" className="sr-only">
            Domain
          </label>
          <input
            id="new-rule-domain"
            type="text"
            value={newRuleDomain}
            onChange={(e) => setNewRuleDomain(e.target.value)}
            placeholder="z. B. ads.example.com"
            className="min-w-[220px] flex-1 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
          />
          <label htmlFor="new-rule-type" className="sr-only">
            Regeltyp
          </label>
          <select
            id="new-rule-type"
            value={newRuleType}
            onChange={(e) => setNewRuleType(e.target.value as 'block' | 'allow')}
            className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-200"
          >
            <option value="block">Blacklist (Blockieren)</option>
            <option value="allow">Whitelist (Immer erlauben)</option>
          </select>
          <button
            type="submit"
            className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-medium text-slate-950 hover:bg-emerald-400"
          >
            <Plus className="h-4 w-4" /> Hinzufügen
          </button>
        </div>
        <p className="text-xs text-slate-400">
          Hinweis: Die Eingabe von <code className="text-slate-200">example.com</code> blockiert
          automatisch auch alle Subdomains wie <code className="text-slate-200">*.example.com</code>
          . Whitelist-Regeln haben immer Vorrang.
        </p>
      </form>

      <div className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/60">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-800 bg-slate-900 text-xs uppercase text-slate-400">
            <tr>
              <th className="px-4 py-3">Domain</th>
              <th className="px-4 py-3">Typ</th>
              <th className="px-4 py-3 text-right">Entfernen</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {rules.length === 0 ? (
              <tr>
                <td colSpan={3} className="px-4 py-8 text-center text-slate-400">
                  Noch keine eigenen Regeln angelegt.
                </td>
              </tr>
            ) : (
              rules.map((r) => (
                <tr key={r.id}>
                  <td className="px-4 py-3 font-mono text-xs text-slate-100">{r.domain}</td>
                  <td className="px-4 py-3">
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                        r.rule_type === 'allow'
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'bg-rose-500/15 text-rose-300'
                      }`}
                    >
                      {r.rule_type === 'allow' ? 'Whitelist' : 'Blacklist'}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-right">
                    <button
                      onClick={() => handleDeleteRule(r.domain)}
                      className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-rose-400"
                      title="Entfernen"
                      aria-label={`Regel für ${r.domain} entfernen`}
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
