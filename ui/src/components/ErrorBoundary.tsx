import React from 'react'
import { AlertTriangle, RotateCcw } from 'lucide-react'
import { Button, Card } from './ui'

interface Props {
  resetKey: string
  children: React.ReactNode
}

interface State {
  error: Error | null
}

export class ErrorBoundary extends React.Component<Props, State> {
  state: State = { error: null }

  static getDerivedStateFromError(error: Error): State {
    return { error }
  }

  componentDidUpdate(prevProps: Props) {
    if (prevProps.resetKey !== this.props.resetKey && this.state.error) {
      this.setState({ error: null })
    }
  }

  render() {
    if (this.state.error) {
      return (
        <Card className="border-rose-500/40 p-6">
          <div className="flex items-start gap-3">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
            <div className="flex-1 space-y-2">
              <h2 className="text-sm font-semibold text-rose-200">
                Something went wrong rendering this view
              </h2>
              <pre className="overflow-auto rounded-lg border border-rose-500/20 bg-[#070b12] p-3 font-mono text-xs text-rose-300">
                {this.state.error.message}
              </pre>
              <div className="flex gap-2 pt-1">
                <Button size="sm" onClick={() => this.setState({ error: null })}>
                  <RotateCcw className="h-3.5 w-3.5" /> Retry View
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    this.setState({ error: null })
                    window.location.href = '/'
                  }}
                >
                  Back to Overview
                </Button>
              </div>
            </div>
          </div>
        </Card>
      )
    }
    return this.props.children
  }
}
