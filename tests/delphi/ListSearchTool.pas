// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ListSearchTool;
{$MODE DELPHIUNICODE}
// Tests of the search modes of NativeLens.ListSearch (the similar search with the own routine of the Free Pascal build).
uses SysUtils, NativeLens.ListSearch;
var
  Fails: Integer = 0;
procedure T(const Name: string; Mode: TSearchMode; const Query, Text: string; Case_, Expected: Boolean);
var
  M: TQueryMatcher;
  R: Boolean;
begin
  M := TQueryMatcher.Create(Query, Mode, Case_);
  try
    R := M.Matches(Text);
    if R <> Expected then
    begin
      Inc(Fails);
      WriteLn('FAIL ', Name, ': "', Query, '" in "', Text, '" gave ', R, ' expected ', Expected, ' error=', M.Error);
    end;
  finally
    M.Free;
  end;
end;
begin
  T('contains', smContains, 'form', 'TForm1.Button', False, True);
  T('contains case', smContains, 'FORM', 'TForm1.Button', True, False);
  T('contains no', smContains, 'xyz', 'TForm1', False, False);
  T('whole word yes', smWholeWord, 'Form1', 'TForm1 Form1 x', False, True);
  T('whole word no', smWholeWord, 'Form', 'TForm1 Forms', False, False);
  T('whole word second', smWholeWord, 'form', 'Forms form', False, True);
  T('starts yes', smStartsWith, 'TBut', 'TButton', False, True);
  T('starts no', smStartsWith, 'Button', 'TButton', False, False);
  T('wild star', smWildcard, 'T*Button', 'TSpeedButton1', False, True);
  T('wild q', smWildcard, 'Form?', 'TForm1', False, True);
  T('wild q no', smWildcard, 'Form?', 'TForm12', False, True);
  T('wild anchored in the middle', smWildcard, 'a*c', 'xxabcxx', False, True);
  T('wild no', smWildcard, 'a*z', 'xxabcxx', False, False);
  T('regex', smRegex, '^T[A-Z][a-z]+1$', 'TForm1', True, True);
  T('regex no', smRegex, '^T[A-Z][a-z]+1$', 'TForm12', True, False);
  T('regex case', smRegex, 'button', 'TButton', False, True);
  T('regex bad', smRegex, '([a-', 'TButton', False, False);
  T('similar exact', smSimilar, 'TStringList', 'class TStringList', False, True);
  T('similar typo', smSimilar, 'TStringLst', 'class TStringList', False, True);
  T('similar two typos', smSimilar, 'TStrngLst', 'class TStringList', False, True);
  T('similar far', smSimilar, 'TStringList', 'TButton', False, False);
  T('similar short exact only', smSimilar, 'abc', 'abd', False, False);
  T('similar short exact', smSimilar, 'abc', 'xabcx', False, True);
  T('similar case', smSimilar, 'TSTRINGLST', 'class tstringlist', False, True);
  T('empty query', smContains, '', 'x', False, False);
  T('distances', smContains, 'a', 'a', False, True);
  if (SimilarDistance(3) <> 0) or (SimilarDistance(5) <> 1) or (SimilarDistance(9) <> 2) or (SimilarDistance(20) <> 3) then
  begin
    Inc(Fails);
    WriteLn('FAIL distances');
  end;
  WriteLn('failures: ', Fails);
  if Fails > 0 then Halt(1);
end.
