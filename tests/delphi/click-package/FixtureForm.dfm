object ProbeForm: TProbeForm
  Caption = 'NativeLens test'
  inline ProbeFrame: TProbeFrame
    inherited ProbeButton: TButton
      OnClick = ProbeButtonClick
    end
  end
end
