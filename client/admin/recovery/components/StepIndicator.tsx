import {
  CheckCircle2,
  ClipboardCheck,
  ShieldAlert,
  ShieldCheck,
  KeyRound,
} from "lucide-react";

export type RecoveryWizardStep = 1 | 2 | 3 | 4;

export interface StepIndicatorProps {
  currentStep: RecoveryWizardStep;
}

interface StepMeta {
  id: RecoveryWizardStep;
  label: string;
}

const STEPS: readonly StepMeta[] = [
  { id: 1, label: "Warning & Containment" },
  { id: 2, label: "Verify Identity" },
  { id: 3, label: "Review & Remediate" },
  { id: 4, label: "Confirm & Finish" },
];

function renderStepIcon(stepId: RecoveryWizardStep, isDone: boolean) {
  if (isDone) {
    return <CheckCircle2 size={16} aria-hidden="true" />;
  }
  switch (stepId) {
    case 1:
      return <ShieldAlert size={16} aria-hidden="true" />;
    case 2:
      return <KeyRound size={16} aria-hidden="true" />;
    case 3:
      return <ClipboardCheck size={16} aria-hidden="true" />;
    case 4:
      return <ShieldCheck size={16} aria-hidden="true" />;
  }
}

export function StepIndicator({ currentStep }: StepIndicatorProps) {
  return (
    <nav className="step-indicator" aria-label="Recovery progress">
      <ol className="step-list">
        {STEPS.map((step) => {
          const isActive = step.id === currentStep;
          const isDone = step.id < currentStep;
          const className = [
            "step-item",
            isActive ? "step-item--active" : "",
            isDone ? "step-item--done" : "",
          ]
            .filter(Boolean)
            .join(" ");

          return (
            <li
              key={step.id}
              className={className}
              aria-current={isActive ? "step" : undefined}
            >
              <span className="step-number">{step.id}</span>
              {renderStepIcon(step.id, isDone)}
              <span>{step.label}</span>
              {isDone ? <span className="sr-only"> (completed)</span> : null}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}
