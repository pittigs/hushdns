import React, { useState } from 'react';
import { Trash2 } from 'lucide-react';
import { api, CustomRule, HttpError } from '../../api';
import type { AdminTabContext } from './types';
import { btnIconDanger, btnPrimary, input, panel, table, tbody, td, th, thead } from '../ui';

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
      const invalid = e instanceof HttpError && e.status === 400;
      reportError(e, invalid ? 'Ungültige Domain' : 'Regel konnte nicht gespeichert werden.');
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
    <div className="space-y-5">
      <form onSubmit={handleAddRule} className={`${panel} space-y-2 p-4`}>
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
            className={`${input} min-w-[220px] flex-1 font-mono placeholder:font-sans`}
          />
          <label htmlFor="new-rule-type" className="sr-only">
            Regeltyp
          </label>
          <select
            id="new-rule-type"
            value={newRuleType}
            onChange={(e) => setNewRuleType(e.target.value as 'block' | 'allow')}
            className={input}
          >
            <option value="block">Blacklist (Blockieren)</option>
            <option value="allow">Whitelist (Immer erlauben)</option>
          </select>
          <button type="submit" className={btnPrimary}>
            Hinzufügen
          </button>
        </div>
        <p className="text-sm text-muted">
          Hinweis: Die Eingabe von <code className="font-mono text-ink">example.com</code> blockiert
          automatisch auch alle Subdomains wie{' '}
          <code className="font-mono text-ink">*.example.com</code>. Whitelist-Regeln haben immer
          Vorrang.
        </p>
      </form>

      <div className={`${panel} overflow-x-auto`}>
        <table className={table}>
          <thead className={thead}>
            <tr>
              <th className={th}>Domain</th>
              <th className={th}>Typ</th>
              <th className={`${th} text-right`}>Entfernen</th>
            </tr>
          </thead>
          <tbody className={tbody}>
            {rules.length === 0 ? (
              <tr>
                <td colSpan={3} className="px-4 py-8 text-center text-muted">
                  Noch keine eigenen Regeln angelegt.
                </td>
              </tr>
            ) : (
              rules.map((r) => (
                <tr key={r.id}>
                  <td className={`${td} font-mono text-ink`}>{r.domain}</td>
                  <td className={td}>
                    <span
                      className={`inline-flex items-center gap-1.5 text-sm ${
                        r.rule_type === 'allow' ? 'text-ok' : 'text-signal'
                      }`}
                    >
                      {r.rule_type === 'allow' ? 'Whitelist' : 'Blacklist'}
                    </span>
                  </td>
                  <td className={`${td} py-1.5 text-right`}>
                    <button
                      type="button"
                      onClick={() => handleDeleteRule(r.domain)}
                      className={btnIconDanger}
                      title="Entfernen"
                      aria-label={`Regel für ${r.domain} entfernen`}
                    >
                      <Trash2 className="h-4 w-4" aria-hidden="true" />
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
