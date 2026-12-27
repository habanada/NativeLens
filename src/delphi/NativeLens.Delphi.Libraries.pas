// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeLens.Delphi.Libraries;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$B-}

// Where a unit name comes from. The names of the units that ship with Delphi 6 and Delphi 12 (the .dcu files of their library folders,
// 2193 names) are the reference for "library" (RTL, VCL, and what Delphi delivers with them, such as Indy). Older Delphi versions have no
// namespace prefixes (uxtheme, ioutils), so a name is also compared with the last segment of the shipped names. A short list of known third-party
// units (the Inno Setup runtime, found in the Delphi corpus) is kept separately. Everything else is not claimed to be anything.

interface

uses {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF};

type
  TDelphiUnitOrigin = (uoLibrary, uoThirdParty, uoDefaultName, uoUnknown);

// Library: ships with Delphi 6 or 12. ThirdParty: in the known list (Group tells which). DefaultName: unit1, project1 ... as the IDE names new units.
// Unknown: none of these; no claim about it.
function DelphiUnitOrigin(const UnitName: string; out Group: string): TDelphiUnitOrigin;
function IsDelphiLibraryUnit(const UnitName: string): Boolean;
function DelphiUnitOriginText(Origin: TDelphiUnitOrigin): string;
function DelphiLibraryUnitCount: Integer;
// lower case, the unit name as it is (with its namespace)
function CanonicalUnitName(const UnitName: string): string;
// the last segment of a dotted name: system.sysutils -> sysutils
function LastUnitSegment(const UnitName: string): string;

implementation

uses {$IFDEF FPC}Generics.Collections{$ELSE}System.Generics.Collections{$ENDIF};

const
  ShippedUnits: array[0..2192] of string = (
    'accctrl', 'access2000', 'access2010', 'accessxp', 'aclapi', 'activex', 'actnctrls', 'actnlist', 'actnman', 'actnmenus', 'actnres',
    'adaptreq', 'adoconed', 'adoconst', 'adodb', 'adodb2000', 'adodb2010', 'adodbxp', 'adoint', 'apacheapp', 'apachehttp', 'appevnts',
    'arrowcha', 'arrowedi', 'ascrlib', 'aspbehavior', 'asptlb', 'autoadap', 'autodisp', 'axctrls', 'axisincr', 'axmaxmin', 'azureui',
    'bandactn', 'bde', 'bdeconst', 'bdemts', 'binder2000', 'bindhelp', 'bindinggraphresstrs', 'bindinggraphviewnodes', 'brkrconst',
    'brushdlg', 'bubblech', 'bubbledi', 'buttons', 'calendar', 'cgiapp', 'cgihttp', 'chart', 'checklst', 'classes', 'clipbrd', 'cmadmctl',
    'colorgrd', 'comadmin', 'comapp', 'comconst', 'comctrls', 'comhttp', 'commctrl', 'commdlg', 'comobj', 'compprod', 'comserv', 'comstrs',
    'comsvcs', 'consts', 'contnrs', 'controls', 'convutils', 'copyprsr', 'corbacon', 'corbaobj', 'corbardm', 'corbastd', 'corbavcl',
    'corbcnst', 'cpl', 'crtl', 'ctlconsts', 'ctlpanel', 'customizedlg', 'dao2000', 'dao2010', 'daoxp', 'data.bind.components',
    'data.bind.consts', 'data.bind.controls', 'data.bind.dblinks', 'data.bind.dbscope', 'data.bind.dbxscope', 'data.bind.editors',
    'data.bind.engext', 'data.bind.gendata', 'data.bind.grid', 'data.bind.json', 'data.bind.objectscope', 'data.bind.observerlinks',
    'data.cloud.amazonapi', 'data.cloud.amazonapi.lifecycle', 'data.cloud.azureapi', 'data.cloud.azureapi.storageanalytics',
    'data.cloud.cloudapi', 'data.cloud.cloudresstrs', 'data.db', 'data.dbbytebuffer', 'data.dbcommon', 'data.dbcommontypes',
    'data.dbconnadmin', 'data.dbconsts', 'data.dbjson', 'data.dbxcdsreaders', 'data.dbxclassregistry', 'data.dbxclient',
    'data.dbxclientresstrs', 'data.dbxcommon', 'data.dbxcommonindy', 'data.dbxcommonresstrs', 'data.dbxcommontable',
    'data.dbxcompressionfilter', 'data.dbxdataexpressmetadataprovider', 'data.dbxdatasets', 'data.dbxdbreaders', 'data.dbxdelegate',
    'data.dbxdynalink', 'data.dbxdynalinknative', 'data.dbxencryption', 'data.dbxhttplayer', 'data.dbxinterbase',
    'data.dbxinterbasemetadata', 'data.dbxinterbasemetadatareader', 'data.dbxinterbasemetadatawriter', 'data.dbxinterbasereadonlymetadata',
    'data.dbxjson', 'data.dbxjsoncommon', 'data.dbxjsonreflect', 'data.dbxmessagehandlercommon', 'data.dbxmessagehandlerjsonclient',
    'data.dbxmessagehandlerjsoncommon', 'data.dbxmetadatacommandfactory', 'data.dbxmetadatacommon', 'data.dbxmetadatanames',
    'data.dbxmetadataprovider', 'data.dbxmetadatareader', 'data.dbxmetadatautil', 'data.dbxmetadatawriter',
    'data.dbxmetadatawriterfactory', 'data.dbxmysql', 'data.dbxmysqlmetadata', 'data.dbxmysqlmetadatareader',
    'data.dbxmysqlmetadatawriter', 'data.dbxmysqlreadonlymetadata', 'data.dbxopenssl', 'data.dbxopensslres', 'data.dbxplatform',
    'data.dbxpool', 'data.dbxsocketchannelnative', 'data.dbxsqlite', 'data.dbxsqlitemetadata', 'data.dbxsqlitemetadatareader',
    'data.dbxsqlitemetadatawriter', 'data.dbxsqlitereadonlymetadata', 'data.dbxsqliteresstrs', 'data.dbxsqlscanner', 'data.dbxstream',
    'data.dbxstreamplatform', 'data.dbxtablefactory', 'data.dbxtrace', 'data.dbxtransport', 'data.dbxtransportfilter',
    'data.dbxtypedtablestorage', 'data.dsutil', 'data.fmtbcd', 'data.sqlconst', 'data.sqlexpr', 'data.sqltimst', 'data.win.adoconed',
    'data.win.adoconst', 'data.win.adodb', 'databkr', 'datasnap.databkr', 'datasnap.dbclient', 'datasnap.dsintf',
    'datasnap.dsproxydelphinative', 'datasnap.midas', 'datasnap.midconst', 'datasnap.provider', 'datasnap.win.mconnect',
    'datasnap.win.midascon', 'datasnap.win.mtsrdm', 'datasnap.win.objbrkr', 'datasnap.win.sconnect', 'datasnap.win.tconnect',
    'datasnap.xmlxform', 'dateutils', 'db', 'dbactns', 'dbadapt', 'dbadaptimg', 'dbbdeweb', 'dbcgrids', 'dbchart', 'dbclient', 'dbcommon',
    'dbconnadmin', 'dbconsts', 'dbctrls', 'dbeditch', 'dbexcept', 'dbexpdb2', 'dbexpint', 'dbexpmys', 'dbexpora', 'dbgrids', 'dbinpreq',
    'dblocal', 'dblocalb', 'dblocali', 'dblocals', 'dblogdlg', 'dblookup', 'dbolectl', 'dbpwdlg', 'dbtables', 'dbweb',
    'dbxcustomdatagenerator', 'dbxdatagenerator', 'dbxdbmetadata', 'dbxpress', 'dbxpressweb', 'dbxtest', 'dbxtestresstrs', 'dclindy',
    'ddeman', 'ddeml', 'dialogs', 'diroutln', 'dlgs', 'drintf', 'drtable', 'dsazdlgacl', 'dsazdlgblock', 'dsazdlgblockblob',
    'dsazdlgblockprops', 'dsazdlgcopyblob', 'dsazdlgcreatecontainer', 'dsazdlgmetadata', 'dsazdlgpage', 'dsazdlgpageblob',
    'dsazdlgpageprops', 'dsazdlgputblocklist', 'dsazdlgsnapshotblob', 'dsazure', 'dsazureblob', 'dsazuremessagedialog', 'dsazurequeue',
    'dsazurequeuemetadatadialog', 'dsazuretable', 'dsazuretabledialog', 'dsazuretablerowdialog', 'dsintf', 'dsndbcst', 'dsprod',
    'dtdschema', 'dunitabout', 'dunitconsts', 'dunitmainform', 'dunittestrunner', 'dunitx.assert', 'dunitx.assert.ex', 'dunitx.attributes',
    'dunitx.autodetect.console', 'dunitx.banner', 'dunitx.categoryexpression', 'dunitx.commandline.optiondef',
    'dunitx.commandline.options', 'dunitx.commandline.parser', 'dunitx.comparableformat', 'dunitx.comparableformat.csv',
    'dunitx.comparableformat.xml', 'dunitx.consolewriter.base', 'dunitx.constants', 'dunitx.dunitcompatibility', 'dunitx.exceptions',
    'dunitx.extensibility', 'dunitx.extensibility.pluginmanager', 'dunitx.filterbuilder', 'dunitx.filters', 'dunitx.fixtureproviderplugin',
    'dunitx.fixtureresult', 'dunitx.generics', 'dunitx.helpers', 'dunitx.init', 'dunitx.internaldataprovider', 'dunitx.internalinterfaces',
    'dunitx.ioc', 'dunitx.loggers.console', 'dunitx.loggers.gui.vcl', 'dunitx.loggers.gui.vcl.richedit', 'dunitx.loggers.guix',
    'dunitx.loggers.null', 'dunitx.loggers.text', 'dunitx.loggers.xml.junit', 'dunitx.loggers.xml.nunit', 'dunitx.loggers.xml.xunit',
    'dunitx.memoryleakmonitor.default', 'dunitx.optionsdefinition', 'dunitx.resstrs', 'dunitx.runresults', 'dunitx.stacktrace.eurekalog7',
    'dunitx.stacktrace.jcl', 'dunitx.stacktrace.madexcept3', 'dunitx.stacktrace.madexcept4', 'dunitx.stacktrace.madexcept5', 'dunitx.test',
    'dunitx.testdataprovider', 'dunitx.testfixture', 'dunitx.testframework', 'dunitx.testnameparser', 'dunitx.testresult',
    'dunitx.testrunner', 'dunitx.timeout', 'dunitx.types', 'dunitx.utils', 'dunitx.utils.xml', 'dunitx.weakreference',
    'dunitx.windows.console', 'editchar', 'encddecd', 'excel2000', 'excel2010', 'excelxp', 'exdispid', 'extactns', 'extctrls', 'extdlgs',
    'fastmmmemleakmonitor', 'filectrl', 'firedac.ado.import', 'firedac.ado.migrate', 'firedac.bde.import', 'firedac.cds.localsql',
    'firedac.comp.batchmove', 'firedac.comp.batchmove.dataset', 'firedac.comp.batchmove.json', 'firedac.comp.batchmove.sql',
    'firedac.comp.batchmove.text', 'firedac.comp.client', 'firedac.comp.dataset', 'firedac.comp.qbe', 'firedac.comp.script',
    'firedac.comp.scriptcommands', 'firedac.comp.ui', 'firedac.consoleui.script', 'firedac.consoleui.wait', 'firedac.dapt',
    'firedac.dapt.column', 'firedac.dapt.intf', 'firedac.dats', 'firedac.dbx.migrate', 'firedac.fmxui.async', 'firedac.fmxui.error',
    'firedac.fmxui.login', 'firedac.fmxui.optsbase', 'firedac.fmxui.script', 'firedac.fmxui.wait', 'firedac.moni.base',
    'firedac.moni.custom', 'firedac.moni.flatfile', 'firedac.moni.remotebase', 'firedac.moni.remoteclient', 'firedac.moni.remoteserver',
    'firedac.phys', 'firedac.phys.ads', 'firedac.phys.adscli', 'firedac.phys.adsdef', 'firedac.phys.adsmeta', 'firedac.phys.adswrapper',
    'firedac.phys.asameta', 'firedac.phys.db2meta', 'firedac.phys.dsmeta', 'firedac.phys.fb', 'firedac.phys.fbdef', 'firedac.phys.ib',
    'firedac.phys.ibbase', 'firedac.phys.ibcli', 'firedac.phys.ibdef', 'firedac.phys.iblitedef', 'firedac.phys.ibmeta',
    'firedac.phys.ibwrapper', 'firedac.phys.infxmeta', 'firedac.phys.intf', 'firedac.phys.meta', 'firedac.phys.mongodbmeta',
    'firedac.phys.msacc', 'firedac.phys.msaccdef', 'firedac.phys.msaccmeta', 'firedac.phys.mssqlmeta', 'firedac.phys.mysql',
    'firedac.phys.mysqlcli', 'firedac.phys.mysqldef', 'firedac.phys.mysqlmeta', 'firedac.phys.mysqlwrapper', 'firedac.phys.nexusmeta',
    'firedac.phys.odbcbase', 'firedac.phys.odbccli', 'firedac.phys.odbcwrapper', 'firedac.phys.oraclemeta', 'firedac.phys.pg',
    'firedac.phys.pgcli', 'firedac.phys.pgdef', 'firedac.phys.pgmeta', 'firedac.phys.pgwrapper', 'firedac.phys.sqlgenerator',
    'firedac.phys.sqlite', 'firedac.phys.sqlitecli', 'firedac.phys.sqlitedef', 'firedac.phys.sqlitemeta', 'firedac.phys.sqlitevdataset',
    'firedac.phys.sqlitewrapper', 'firedac.phys.sqlitewrapper.fdestat', 'firedac.phys.sqlitewrapper.stat', 'firedac.phys.sqlpreprocessor',
    'firedac.phys.tdatameta', 'firedac.stan.async', 'firedac.stan.cipher', 'firedac.stan.consts', 'firedac.stan.def', 'firedac.stan.error',
    'firedac.stan.expr', 'firedac.stan.exprfuncs', 'firedac.stan.factory', 'firedac.stan.intf', 'firedac.stan.option',
    'firedac.stan.param', 'firedac.stan.pool', 'firedac.stan.resstrs', 'firedac.stan.sqltimeint', 'firedac.stan.storage',
    'firedac.stan.storagebin', 'firedac.stan.storagejson', 'firedac.stan.storagexml', 'firedac.stan.tracer', 'firedac.stan.util',
    'firedac.ui', 'firedac.ui.intf', 'firedac.vclui.about', 'firedac.vclui.async', 'firedac.vclui.connedit', 'firedac.vclui.controls',
    'firedac.vclui.designtimeoptions', 'firedac.vclui.error', 'firedac.vclui.fetchoptions', 'firedac.vclui.fields',
    'firedac.vclui.formatoptions', 'firedac.vclui.login', 'firedac.vclui.memo', 'firedac.vclui.optsbase', 'firedac.vclui.qedit',
    'firedac.vclui.resourceoptions', 'firedac.vclui.script', 'firedac.vclui.updateoptions', 'firedac.vclui.usedit', 'firedac.vclui.wait',
    'flatsb', 'flineedi', 'fmtbcd', 'fmx.acceleratorkey', 'fmx.acceleratorkey.win', 'fmx.actnlist', 'fmx.addressbook',
    'fmx.addressbook.types', 'fmx.advertising', 'fmx.analytics', 'fmx.analytics.appanalytics', 'fmx.ani', 'fmx.ase.importer',
    'fmx.ase.lexer', 'fmx.ase.model', 'fmx.behaviormanager', 'fmx.bind.consts', 'fmx.bind.dbengext', 'fmx.bind.dblinks',
    'fmx.bind.editors', 'fmx.bind.gendata', 'fmx.bind.grid', 'fmx.bind.navigator', 'fmx.bufferedlayout', 'fmx.calendar',
    'fmx.calendar.style', 'fmx.calendaredit', 'fmx.calendaredit.style', 'fmx.canvas.d2d', 'fmx.canvas.gdip', 'fmx.canvas.gpu',
    'fmx.canvas.gpu.helpers', 'fmx.clipboard', 'fmx.clipboard.win', 'fmx.colors', 'fmx.comboedit', 'fmx.comboedit.style',
    'fmx.combotrackbar', 'fmx.combotrackbar.style', 'fmx.consts', 'fmx.context.dx11', 'fmx.context.dx9', 'fmx.controls',
    'fmx.controls.android', 'fmx.controls.ios', 'fmx.controls.mac', 'fmx.controls.model', 'fmx.controls.ole', 'fmx.controls.presentation',
    'fmx.controls.win', 'fmx.controls3d', 'fmx.dae.importer', 'fmx.dae.model', 'fmx.dae.schema', 'fmx.dae.schema.gles',
    'fmx.dae.schema.mathtypes', 'fmx.datetimectrls', 'fmx.datetimectrls.types', 'fmx.dialoghelper', 'fmx.dialogs', 'fmx.dialogs.default',
    'fmx.dialogs.win', 'fmx.dialogservice', 'fmx.dialogservice.async', 'fmx.dialogservice.sync', 'fmx.edit', 'fmx.edit.style',
    'fmx.edit.style.new', 'fmx.edit.win', 'fmx.editbox', 'fmx.editbox.style', 'fmx.effects', 'fmx.extctrls', 'fmx.filter',
    'fmx.filter.custom', 'fmx.filter.effects', 'fmx.filter.standard', 'fmx.fontglyphs', 'fmx.fontglyphs.win', 'fmx.fontmanager',
    'fmx.fontmanager.win', 'fmx.forms', 'fmx.forms.border', 'fmx.forms.border.win', 'fmx.forms3d', 'fmx.gestures', 'fmx.gestures.win',
    'fmx.graphics', 'fmx.grid', 'fmx.grid.style', 'fmx.header', 'fmx.helpers.win', 'fmx.idantifreeze', 'fmx.imglist', 'fmx.import',
    'fmx.inapppurchase', 'fmx.inertialmovement', 'fmx.keymapping', 'fmx.layers3d', 'fmx.layouts', 'fmx.listbox', 'fmx.listbox.selection',
    'fmx.listview', 'fmx.listview.adapters.base', 'fmx.listview.appearances', 'fmx.listview.dynamicappearance', 'fmx.listview.types',
    'fmx.magnifierglass', 'fmx.maps', 'fmx.maps.dummy', 'fmx.materials', 'fmx.materials.canvas', 'fmx.materialsources', 'fmx.media',
    'fmx.media.win', 'fmx.medialibrary', 'fmx.medialibrary.actions', 'fmx.memo', 'fmx.memo.style', 'fmx.memo.style.new', 'fmx.memo.types',
    'fmx.memo.win', 'fmx.menus', 'fmx.mobilepreview', 'fmx.multiresbitmap', 'fmx.multitouch', 'fmx.multitouch.win', 'fmx.multiview',
    'fmx.multiview.presentations', 'fmx.multiview.types', 'fmx.multiview.types.style', 'fmx.numberbox', 'fmx.numberbox.style',
    'fmx.obj.importer', 'fmx.obj.model', 'fmx.objects', 'fmx.objects3d', 'fmx.phonedialer', 'fmx.phonedialer.actions', 'fmx.pickers',
    'fmx.pickers.default', 'fmx.platform', 'fmx.platform.common', 'fmx.platform.device.win', 'fmx.platform.logger.win',
    'fmx.platform.menu.win', 'fmx.platform.metrics', 'fmx.platform.metrics.win', 'fmx.platform.savestate.win', 'fmx.platform.screen.win',
    'fmx.platform.timer.win', 'fmx.platform.win', 'fmx.presentation.factory', 'fmx.presentation.messages', 'fmx.presentation.style',
    'fmx.presentation.style.common', 'fmx.presentation.win', 'fmx.presentation.win.style', 'fmx.printer', 'fmx.printer.win',
    'fmx.screenreader', 'fmx.screenreader.win', 'fmx.scrollbox', 'fmx.scrollbox.style', 'fmx.scrollbox.win', 'fmx.searchbox',
    'fmx.searchbox.style', 'fmx.skia', 'fmx.skia.animatedcodec', 'fmx.skia.canvas', 'fmx.skia.canvas.gl', 'fmx.skia.canvas.metal',
    'fmx.skia.canvas.vulkan', 'fmx.skia.filter', 'fmx.skia.printer', 'fmx.spellchecker', 'fmx.spinbox', 'fmx.spinbox.style',
    'fmx.stdactns', 'fmx.stdctrls', 'fmx.strokebuilder', 'fmx.styles', 'fmx.styles.objects', 'fmx.styles.switch', 'fmx.surfaces',
    'fmx.switch.style', 'fmx.switch.win', 'fmx.tabcontrol', 'fmx.text', 'fmx.text.autoscrollcontroller', 'fmx.text.deprecated',
    'fmx.text.imerender', 'fmx.text.interactiveselectors', 'fmx.text.lineslayout', 'fmx.text.selectioncontroller',
    'fmx.text.spellingmanager', 'fmx.text.texteditor', 'fmx.text.undomanager', 'fmx.textlayout', 'fmx.textlayout.gpu', 'fmx.treeview',
    'fmx.types', 'fmx.types3d', 'fmx.utils', 'fmx.viewport3d', 'fmx.virtualkeyboard', 'fmx.virtualkeyboard.win', 'fmx.webbrowser',
    'fmx.webbrowser.win', 'fmx.windowsstore', 'fmx.zorder', 'fmx.zorder.win', 'fmxtee.canvas', 'fmxtee.chart', 'fmxtee.chart.functions',
    'fmxtee.chart.gallerypanel', 'fmxtee.chart.listbox', 'fmxtee.chart3d', 'fmxtee.constants', 'fmxtee.editor.aspect',
    'fmxtee.editor.axis', 'fmxtee.editor.axisincr', 'fmxtee.editor.axismaxmin', 'fmxtee.editor.brush', 'fmxtee.editor.chart',
    'fmxtee.editor.customshape', 'fmxtee.editor.font', 'fmxtee.editor.formatting', 'fmxtee.editor.functions.gallery',
    'fmxtee.editor.gallery', 'fmxtee.editor.general', 'fmxtee.editor.gradient', 'fmxtee.editor.legend', 'fmxtee.editor.margins',
    'fmxtee.editor.paging', 'fmxtee.editor.panel', 'fmxtee.editor.picture', 'fmxtee.editor.selectlist', 'fmxtee.editor.series',
    'fmxtee.editor.series.area', 'fmxtee.editor.series.bar.stack', 'fmxtee.editor.series.circled', 'fmxtee.editor.series.custom',
    'fmxtee.editor.series.custombar', 'fmxtee.editor.series.fastline', 'fmxtee.editor.series.pie', 'fmxtee.editor.series.pointer',
    'fmxtee.editor.shadow', 'fmxtee.editor.source', 'fmxtee.editor.strings', 'fmxtee.editor.stroke', 'fmxtee.editor.symbol',
    'fmxtee.editor.textshape', 'fmxtee.editor.title', 'fmxtee.editor.wall', 'fmxtee.engine', 'fmxtee.html', 'fmxtee.procs',
    'fmxtee.radiogroup', 'fmxtee.series', 'forms', 'ganttch', 'ganttedi', 'gauges', 'graph2010', 'graphics', 'graphutil', 'graphview',
    'grids', 'guitesting', 'guitestrunner', 'helpintfs', 'httpapp', 'httpd', 'httpintr', 'httpparse', 'httpprod', 'httpsoaptopasbind',
    'ib', 'ibbatchmove', 'ibblob', 'ibconst', 'ibctrls', 'ibcustomdataset', 'ibdatabase', 'ibdatabaseinfo', 'ibdclconst', 'iberrorcodes',
    'ibevents', 'ibevnts', 'ibexternals', 'ibextract', 'ibgeneratoreditor', 'ibheader', 'ibinstall', 'ibinstallheader', 'ibintf',
    'ibmxmldom', 'ibproc32', 'ibquery', 'ibrestoreeditor', 'ibsecurityeditor', 'ibserviceeditor', 'ibservices', 'ibsql', 'ibsqlmonitor',
    'ibstoredproc', 'ibtable', 'ibupdatesql', 'ibutils', 'ibx.ib', 'ibx.ibbatchupdate', 'ibx.ibbind', 'ibx.ibbind.consts', 'ibx.ibblob',
    'ibx.ibconnectionbroker', 'ibx.ibcsmonitor', 'ibx.ibcustomdataset', 'ibx.ibdatabase', 'ibx.ibdatabaseinfo', 'ibx.ibdatabaseini',
    'ibx.iberrorcodes', 'ibx.ibevents', 'ibx.ibexternals', 'ibx.ibextract', 'ibx.ibfieldhelper', 'ibx.ibfilterdialog',
    'ibx.ibfiltersummary', 'ibx.ibheader', 'ibx.ibinputoutput', 'ibx.ibinstall', 'ibx.ibinstallheader', 'ibx.ibintf', 'ibx.ibquery',
    'ibx.ibscript', 'ibx.ibservices', 'ibx.ibsql', 'ibx.ibsqlmonitor', 'ibx.ibstoredproc', 'ibx.ibsubscription', 'ibx.ibtable',
    'ibx.ibupdatesql', 'ibx.ibutils', 'ibx.ibvisualconst', 'ibx.ibxconst', 'ibx.ibxmlheader', 'ibxconst', 'idabout',
    'idallauthentications', 'idallftplistparsers', 'idallheadercoders', 'idantifreeze', 'idantifreezebase', 'idasn1util',
    'idassignednumbers', 'idattachment', 'idattachmentfile', 'idattachmentmemory', 'idauthentication', 'idauthenticationdigest',
    'idauthenticationmanager', 'idauthenticationntlm', 'idauthenticationsspi', 'idbasecomponent', 'idblockcipherintercept', 'idbuffer',
    'idchargenserver', 'idchargenudpserver', 'idcharsets', 'idcmdtcpclient', 'idcmdtcpserver', 'idcoder', 'idcoder00e', 'idcoder3to4',
    'idcoderbinhex4', 'idcoderheader', 'idcoderimf', 'idcodermessagedigest', 'idcodermime', 'idcoderquotedprintable', 'idcodertext',
    'idcoderuue', 'idcoderxxe', 'idcommandhandlers', 'idcomponent', 'idcompressionintercept', 'idcompressorzlib',
    'idconnectthroughhttpproxy', 'idcontainers', 'idcontext', 'idcookie', 'idcookiemanager', 'idctypes', 'idcustomhttpserver',
    'idcustomtcpserver', 'idcustomtransparentproxy', 'iddatetimestamp', 'iddaytime', 'iddaytimeserver', 'iddaytimeudp',
    'iddaytimeudpserver', 'iddict', 'iddictcommon', 'iddictserver', 'iddiscardserver', 'iddiscardudpserver', 'iddnscommon',
    'iddnsresolver', 'iddnsserver', 'iddsnbasecmpedt', 'iddsnnewmessagepart', 'iddsnpropedbinding', 'iddsnregister', 'idecho',
    'idechoserver', 'idechoudp', 'idechoudpserver', 'idemailaddress', 'idexception', 'idexceptioncore', 'idexplicittlsclientserverbase',
    'idfinger', 'idfingerserver', 'idfips', 'idfsp', 'idftp', 'idftpbasefilesystem', 'idftpcommon', 'idftplist', 'idftplistoutput',
    'idftplistparseas400', 'idftplistparsebase', 'idftplistparsebullgcos7', 'idftplistparsebullgcos8', 'idftplistparsechameleonnewt',
    'idftplistparseciscoios', 'idftplistparsedistincttcpip', 'idftplistparseeplf', 'idftplistparsehellsoft', 'idftplistparseieftpgateway',
    'idftplistparseka9q', 'idftplistparsemicrowareos9', 'idftplistparsempeix', 'idftplistparsemusic', 'idftplistparsemvs',
    'idftplistparsencsafordos', 'idftplistparsencsaformacos', 'idftplistparsenovellnetware', 'idftplistparsenovellnetwarepsu',
    'idftplistparseos2', 'idftplistparsepcnfsd', 'idftplistparsepctcp', 'idftplistparsestercomos390exp', 'idftplistparsestercomunixent',
    'idftplistparsestratusvos', 'idftplistparsesupertcp', 'idftplistparsetandemguardian', 'idftplistparsetops20', 'idftplistparsetsxplus',
    'idftplistparseunisysclearpath', 'idftplistparseunix', 'idftplistparsevm', 'idftplistparsevms', 'idftplistparsevse',
    'idftplistparsevxworks', 'idftplistparsewfftp', 'idftplistparsewindowsnt', 'idftplistparsewinqvtnet', 'idftplistparsexecommicrortos',
    'idftplisttypes', 'idftpserver', 'idftpservercontextbase', 'idglobal', 'idglobalcore', 'idglobalprotocols', 'idgopher',
    'idgopherconsts', 'idgopherserver', 'idhash', 'idhashcrc', 'idhashelf', 'idhashmessagedigest', 'idhashsha', 'idheadercoder',
    'idheadercoder2022jp', 'idheadercoderbase', 'idheadercoderindy', 'idheadercoderplain', 'idheaderlist', 'idhmac', 'idhmacmd5',
    'idhmacsha1', 'idhostnameserver', 'idhttp', 'idhttpheaderinfo', 'idhttpproxyserver', 'idhttpserver', 'idhttpwebbrokerbridge',
    'idicmpclient', 'idident', 'ididentserver', 'ididn', 'idimap4', 'idimap4server', 'idintercept', 'idinterceptsimlog',
    'idinterceptthrottler', 'idiohandler', 'idiohandlersocket', 'idiohandlerstack', 'idiohandlerstream', 'idipaddress', 'idipaddrmon',
    'idipmcastbase', 'idipmcastclient', 'idipmcastserver', 'idipwatch', 'idirc', 'idircserver', 'idispids', 'idlogbase', 'idlogdebug',
    'idlogevent', 'idlogfile', 'idlogstream', 'idlpr', 'idmailbox', 'idmappedftp', 'idmappedpop3', 'idmappedporttcp', 'idmappedportudp',
    'idmappedtelnet', 'idmessage', 'idmessagebuilder', 'idmessageclient', 'idmessagecoder', 'idmessagecoderbinhex4', 'idmessagecodermime',
    'idmessagecoderquotedprintable', 'idmessagecoderuue', 'idmessagecoderxxe', 'idmessagecoderyenc', 'idmessagecollection',
    'idmessagehelper', 'idmessageparts', 'idmimetypes', 'idmultipartformdata', 'idnetworkcalculator', 'idnntp', 'idnntpserver', 'idntlm',
    'idoc', 'idosfilename', 'idotpcalculator', 'idpop3', 'idpop3server', 'idqotd', 'idqotdserver', 'idqotdudp', 'idqotdudpserver',
    'idrawbase', 'idrawclient', 'idrawfunctions', 'idrawheaders', 'idregister', 'idremotecmdclient', 'idremotecmdserver', 'idreply',
    'idreplyftp', 'idreplyimap4', 'idreplypop3', 'idreplyrfc', 'idreplysmtp', 'idresourcestrings', 'idresourcestringscore',
    'idresourcestringsopenssl', 'idresourcestringsprotocols', 'idresourcestringssspi', 'idresourcestringsuriutils', 'idrexec',
    'idrexecserver', 'idrsh', 'idrshserver', 'idsasl', 'idsasl_cram_md5', 'idsasl_cram_sha1', 'idsasl_crambase', 'idsaslanonymous',
    'idsaslcollection', 'idsasldigest', 'idsaslexternal', 'idsasllogin', 'idsaslotp', 'idsaslplain', 'idsaslskey', 'idsasluserpass',
    'idscheduler', 'idschedulerofthread', 'idschedulerofthreaddefault', 'idschedulerofthreadpool', 'idserverinterceptlogbase',
    'idserverinterceptlogevent', 'idserverinterceptlogfile', 'idserveriohandler', 'idserveriohandlersocket', 'idserveriohandlerstack',
    'idsimpleserver', 'idsmtp', 'idsmtpbase', 'idsmtprelay', 'idsmtpserver', 'idsnmp', 'idsnpp', 'idsntp', 'idsockethandle', 'idsocks',
    'idsocksserver', 'idssl', 'idsslintercept', 'idsslopenssl', 'idsslopensslheaders', 'idsslopensslheaders_static', 'idsspi', 'idstack',
    'idstackbsdbase', 'idstackconsts', 'idstackwindows', 'idstackwinsock', 'idstatus', 'idstream', 'idstreamvcl', 'idstrings', 'idstruct',
    'idsync', 'idsyslog', 'idsyslogmessage', 'idsyslogserver', 'idsystat', 'idsystatserver', 'idsystatudp', 'idsystatudpserver', 'idtask',
    'idtcpclient', 'idtcpconnection', 'idtcpserver', 'idtcpstream', 'idtelnet', 'idtelnetserver', 'idtext', 'idthread',
    'idthreadcomponent', 'idthreadmgr', 'idthreadmgrdefault', 'idthreadmgrpool', 'idthreadsafe', 'idtime', 'idtimeserver', 'idtimeudp',
    'idtimeudpserver', 'idtraceroute', 'idtrivialftp', 'idtrivialftpbase', 'idtrivialftpserver', 'idtunnelcommon', 'idtunnelmaster',
    'idtunnelslave', 'idudpbase', 'idudpclient', 'idudpserver', 'idunixtime', 'idunixtimeserver', 'idunixtimeudp', 'idunixtimeudpserver',
    'iduri', 'iduriutils', 'iduseraccounts', 'iduserpassprovider', 'idvcard', 'idwebdav', 'idwhois', 'idwhoisserver', 'idwinsock',
    'idwinsock2', 'idwship6', 'idyarn', 'idzlib', 'idzlibcompressorbase', 'idzlibconst', 'idzlibheaders', 'ieactions', 'ieconst',
    'imagehlp', 'imglist', 'imm', 'inantifreezebase', 'inassignednumbers', 'inauthentication', 'inbasecomponent', 'inbuffer', 'incharsets',
    'incoder', 'incoder3to4', 'incodermime', 'incomponent', 'incontext', 'incookie', 'incustomhttpserver', 'incustomtcpserver',
    'incustomtransparentproxy', 'indatetimestamp', 'indy', 'indypeerimpl', 'inexception', 'inexceptioncore', 'infips', 'inglobal',
    'inglobalcore', 'inglobalprotocols', 'inhash', 'inhashmessagedigest', 'inheaderlist', 'inhttpheaderinfo', 'inifiles', 'inintercept',
    'iniohandler', 'iniohandlersocket', 'iniohandlerstack', 'inipaddress', 'inreply', 'inreplyrfc', 'inresourcestrings',
    'inresourcestringscore', 'inresourcestringsprotocols', 'inscheduler', 'inschedulerofthread', 'inschedulerofthreaddefault',
    'inserveriohandler', 'inserveriohandlersocket', 'inserveriohandlerstack', 'insockethandle', 'insocks', 'inssl', 'instack',
    'instackbsdbase', 'instackconsts', 'instackwindows', 'instream', 'instreamvcl', 'instrings', 'insync', 'intask', 'intcpclient',
    'intcpconnection', 'intcpserver', 'intfinfo', 'inthread', 'inthreadsafe', 'inudpbase', 'inudpclient', 'inudpserver', 'inuri',
    'inuriutils', 'invconst', 'invoker', 'invokeregistry', 'invrules', 'inwinsock2', 'inwship6', 'inyarn', 'iot.consts',
    'iot.family.bluetoothle', 'iot.family.bluetoothle.gatttypes', 'iot.family.httpdevice', 'iot.family.veradevice', 'ippeerapi',
    'ippeerclient', 'ippeercommon', 'ippeerresstrs', 'ippeerserver', 'isapi', 'isapi2', 'isapiapp', 'isapihttp', 'isapithreadpool', 'isp3',
    'jconsts', 'jpeg', 'junitxmltestrunner', 'leakcheck', 'listactns', 'lzexpand', 'mapi', 'mask', 'masks', 'maskutils', 'math',
    'mconnect', 'menus', 'messages', 'midas', 'midascon', 'midaslib', 'midcomp', 'midconst', 'miditems', 'midprod', 'mmsystem', 'mplayer',
    'msbuildtestrunner', 'mscomctllibxp', 'msdatasrcxp', 'msforms2000', 'mshtmcid', 'mshtmdid', 'mshtml', 'msppt2000', 'msxml', 'msxmldom',
    'mtsobj', 'mtsrdm', 'mtx', 'multimon', 'mxarrays', 'mxbutton', 'mxcommon', 'mxconsts', 'mxdb', 'mxdcube', 'mxdsql', 'mxgraph',
    'mxgrid', 'mxpbar', 'mxpivsrc', 'mxqedcom', 'mxqparse', 'mxstore', 'mxtables', 'nb30', 'nmconst', 'nmdaytim', 'nmecho', 'nmextstr',
    'nmfngr', 'nmftp', 'nmhttp', 'nmmsg', 'nmnntp', 'nmpop3', 'nms_huge', 'nms_stream', 'nmsmtp', 'nmstrm', 'nmtime', 'nmudp', 'nmurl',
    'nmuue', 'ns30fix', 'ns35fix', 'ns36fix', 'nsapi', 'objbrkr', 'office2000', 'office2010', 'officexp', 'oleauto', 'oleconst',
    'olectnrs', 'olectrls', 'oledb', 'oledlg', 'oleserver', 'opconvert', 'opengl', 'optosoapdomconv', 'optosoapdomcustom', 'outline',
    'outlook2000', 'outlook2010', 'outlookxp', 'owc10xp', 'pagitems', 'pendlg', 'penwin', 'powerpoint2010', 'powerpointxp', 'printers',
    'provider', 'psapi', 'psock', 'qactnlist', 'qbuttons', 'qchecklst', 'qclipbrd', 'qcomctrls', 'qconsts', 'qcontrols', 'qdbactns',
    'qdbconsts', 'qdbctrls', 'qdbgrids', 'qdblogdlg', 'qdbpwdlg', 'qdialogs', 'qextctrls', 'qforms', 'qgraphics', 'qgrids', 'qimglist',
    'qmask', 'qmenus', 'qprinters', 'qr3const', 'qrabout', 'qrcomped', 'qrctrls', 'qrdatasu', 'qrenved', 'qrexpbld', 'qrexport', 'qrexpr',
    'qrexpred', 'qrextra', 'qrlabled', 'qrprev', 'qrprgres', 'qrprnsu', 'qrprntr', 'qrtee', 'qsearch', 'qstdactns', 'qstdctrls', 'qstyle',
    'qt', 'qtypes', 'quickrpt', 'registry', 'regstr', 'reqfiles', 'reqmulti', 'rest.authenticator.basic', 'rest.authenticator.oauth',
    'rest.authenticator.oauth.webform.fmx', 'rest.authenticator.oauth.webform.win', 'rest.authenticator.simple', 'rest.backend.bindsource',
    'rest.backend.consts', 'rest.backend.emsfiredac', 'rest.backend.endpoint', 'rest.backend.exception', 'rest.backend.kinveyapi',
    'rest.backend.kinveymetatypes', 'rest.backend.kinveyprovider', 'rest.backend.kinveypushdevice', 'rest.backend.kinveyservices',
    'rest.backend.metatypes', 'rest.backend.parseapi', 'rest.backend.parsemetatypes', 'rest.backend.parseprovider',
    'rest.backend.parsepushdevice', 'rest.backend.parseservices', 'rest.backend.providers', 'rest.backend.pushdevice',
    'rest.backend.pushtypes', 'rest.backend.servicecomponents', 'rest.backend.servicefactory', 'rest.backend.servicetypes',
    'rest.bindsource', 'rest.client', 'rest.consts', 'rest.exception', 'rest.httpclient', 'rest.json', 'rest.json.interceptors',
    'rest.json.types', 'rest.jsonreflect', 'rest.openssl', 'rest.response.adapter', 'rest.types', 'rest.utils', 'richedit', 'rio',
    'rootedit', 'rtlconsts', 'scktcnst', 'scktcomp', 'scktmain', 'sconnect', 'scrptmgr', 'series', 'sesscoln', 'shapeedi', 'sharemem',
    'shdocvw', 'shellapi', 'shellconsts', 'shellctrls', 'shfolder', 'shlobj', 'simpleds', 'sitecomp', 'siteconst', 'siteprod', 'smintf',
    'soap.encddecd', 'soap.httpsoaptopasbind', 'soap.httputil', 'soap.inquire_v1', 'soap.intfinfo', 'soap.invconst', 'soap.invoker',
    'soap.invokeregistry', 'soap.opconvert', 'soap.opconvertoptions', 'soap.optosoapdomconv', 'soap.optosoapdomcustom', 'soap.rio',
    'soap.soapattach', 'soap.soapattachintf', 'soap.soapconn', 'soap.soapconst', 'soap.soapdm', 'soap.soapdomconv', 'soap.soapenv',
    'soap.soaphttpclient', 'soap.soaphttpdisp', 'soap.soaphttppasinv', 'soap.soaphttptrans', 'soap.soaplinked', 'soap.soapmidas',
    'soap.soappasinv', 'soap.typetrans', 'soap.uddihelper', 'soap.webbrokersoap', 'soap.webnode', 'soap.webservexp', 'soap.win.certhelper',
    'soap.wsdlbind', 'soap.wsdlintf', 'soap.wsdlitems', 'soap.wsdllookup', 'soap.wsdlnode', 'soap.wsdlpub', 'soap.wsdlsoap',
    'soap.wsilintf', 'soap.xsbuiltins', 'soapconn', 'soapconst', 'soapdm', 'soapdomconv', 'soapenv', 'soaphttpclient', 'soaphttpdisp',
    'soaphttppasinv', 'soaphttptrans', 'soaplinked', 'soapmidas', 'soappasinv', 'sockets', 'spin', 'sqlconst', 'sqledit', 'sqlexpr',
    'sqltimst', 'stdactnmenus', 'stdactns', 'stdconvs', 'stdctrls', 'stdmain', 'stdvcl', 'strutils', 'svcmgr', 'svrinfoconst',
    'svrlogframe', 'synccontroller', 'syncobjs', 'sysconst', 'sysinit', 'system', 'system.actions', 'system.analytics',
    'system.analytics.appanalytics', 'system.ansistrings', 'system.beacon', 'system.beacon.common', 'system.beacon.components',
    'system.bindings.consts', 'system.bindings.customscope', 'system.bindings.customwrapper', 'system.bindings.evalprotocol',
    'system.bindings.evalsys', 'system.bindings.evaluator', 'system.bindings.expression', 'system.bindings.expressiondefaults',
    'system.bindings.factories', 'system.bindings.graph', 'system.bindings.helper', 'system.bindings.manager',
    'system.bindings.managerdefaults', 'system.bindings.methods', 'system.bindings.notifiercontracts', 'system.bindings.notifierdefaults',
    'system.bindings.objeval', 'system.bindings.outputs', 'system.bindings.search', 'system.bluetooth', 'system.bluetooth.components',
    'system.character', 'system.classes', 'system.contnrs', 'system.convutils', 'system.curl', 'system.dateutils', 'system.devices',
    'system.diagnostics', 'system.generics.collections', 'system.generics.defaults', 'system.hash', 'system.helpintfs', 'system.imagelist',
    'system.inifiles', 'system.internal.debugutils', 'system.internal.excutils', 'system.internal.genericshlpr',
    'system.internal.jsonhlpr', 'system.internal.strhlpr', 'system.internal.varhlpr', 'system.ioutils', 'system.json', 'system.json.bson',
    'system.json.builders', 'system.json.converters', 'system.json.readers', 'system.json.serializers', 'system.json.types',
    'system.json.utils', 'system.json.writers', 'system.jsonconsts', 'system.masks', 'system.maskutils', 'system.math',
    'system.math.vectors', 'system.messaging', 'system.net.fileclient', 'system.net.httpclient', 'system.net.httpclient.curl',
    'system.net.httpclient.win', 'system.net.httpclientcomponent', 'system.net.mime', 'system.net.socket', 'system.net.urlclient',
    'system.netconsts', 'system.netencoding', 'system.netencoding.sqids', 'system.notification', 'system.objauto', 'system.odbc',
    'system.permissions', 'system.pushnotification', 'system.regularexpressions', 'system.regularexpressionsapi',
    'system.regularexpressionsconsts', 'system.regularexpressionscore', 'system.rtlconsts', 'system.rtti', 'system.sensors',
    'system.sensors.components', 'system.sharemem', 'system.simplesharemem', 'system.skia', 'system.skia.api', 'system.sqlite',
    'system.startupcopy', 'system.stdconvs', 'system.strutils', 'system.syncobjs', 'system.sysconst', 'system.sysutils',
    'system.tether.appprofile', 'system.tether.bluetoothadapter', 'system.tether.comm', 'system.tether.consts', 'system.tether.manager',
    'system.tether.networkadapter', 'system.tether.tcpprotocol', 'system.threading', 'system.timespan', 'system.types', 'system.typinfo',
    'system.uiconsts', 'system.uitypes', 'system.varcmplx', 'system.varconv', 'system.variants', 'system.varutils', 'system.vulkan',
    'system.widestrings', 'system.widestrutils', 'system.win.beacon', 'system.win.bluetooth', 'system.win.bluetoothwinrt',
    'system.win.comconst', 'system.win.comobj', 'system.win.comobjwrapper', 'system.win.comserv', 'system.win.crtl', 'system.win.devices',
    'system.win.highdpi', 'system.win.ieinterfaces', 'system.win.internetexplorer', 'system.win.mtsobj', 'system.win.notification',
    'system.win.objcomauto', 'system.win.olecontrols', 'system.win.oleservers', 'system.win.registry', 'system.win.scktcomp',
    'system.win.sensors', 'system.win.sharecontract', 'system.win.stdvcl', 'system.win.taskbar', 'system.win.taskbarcore',
    'system.win.vclcom', 'system.win.winrt', 'system.zip', 'system.zlib', 'system.zlibconst', 'sysutils', 'tabnotbk', 'tabs', 'tecanvas',
    'teeabout', 'teeconst', 'teefunci', 'teegally', 'teelisb', 'teengine', 'teepoedi', 'teeprevi', 'teeprocs', 'teeshape', 'teexport',
    'testextensions', 'testframework', 'testframeworkextension', 'testmodules', 'texttestrunner', 'tlhelp32', 'toolwin', 'types',
    'typetrans', 'typinfo', 'urlhist', 'urlmon', 'valedit', 'varcmplx', 'varconv', 'variants', 'varutils', 'vbide2000', 'vbide2010',
    'vbidexp', 'vcl.abaccessibility', 'vcl.actncolormaps', 'vcl.actnctrls', 'vcl.actnlist', 'vcl.actnman', 'vcl.actnmenus',
    'vcl.actnpopup', 'vcl.appanalytics', 'vcl.appanalytics.consts', 'vcl.appevnts', 'vcl.axctrls', 'vcl.bandactn',
    'vcl.baseimagecollection', 'vcl.bind.consts', 'vcl.bind.controllist', 'vcl.bind.dbengext', 'vcl.bind.editors', 'vcl.bind.gendata',
    'vcl.bind.grid', 'vcl.bind.navigator', 'vcl.buttongroup', 'vcl.buttons', 'vcl.captioneddocktree', 'vcl.categorybuttons',
    'vcl.checklst', 'vcl.clipbrd', 'vcl.cmadmctl', 'vcl.colorgrd', 'vcl.comctrls', 'vcl.comstrs', 'vcl.consts', 'vcl.controllist',
    'vcl.controls', 'vcl.customizedlg', 'vcl.dbactns', 'vcl.dbcgrids', 'vcl.dbclientactns', 'vcl.dbctrls', 'vcl.dbgrids', 'vcl.dblogdlg',
    'vcl.dbolectl', 'vcl.dbpwdlg', 'vcl.ddeman', 'vcl.dialogs', 'vcl.direct2d', 'vcl.docktabset', 'vcl.edge', 'vcl.edgeconst',
    'vcl.extactns', 'vcl.extctrls', 'vcl.extdlgs', 'vcl.filectrl', 'vcl.forms', 'vcl.formtabsbar', 'vcl.graphics', 'vcl.graphutil',
    'vcl.grids', 'vcl.htmlhelpviewer', 'vcl.idantifreeze', 'vcl.imagecollection', 'vcl.imaging.gifconsts', 'vcl.imaging.gifimg',
    'vcl.imaging.jconsts', 'vcl.imaging.jpeg', 'vcl.imaging.pngimage', 'vcl.imaging.pnglang', 'vcl.imglist', 'vcl.imouse', 'vcl.jumplist',
    'vcl.listactns', 'vcl.mask', 'vcl.menus', 'vcl.mplayer', 'vcl.numberbox', 'vcl.oleauto', 'vcl.oleconst', 'vcl.olectnrs',
    'vcl.olectrls', 'vcl.oleserver', 'vcl.outline', 'vcl.platformdefaultstyleactnctrls', 'vcl.printers', 'vcl.recerror',
    'vcl.samples.bind.editors', 'vcl.samples.calendar', 'vcl.samples.diroutln', 'vcl.samples.gauges', 'vcl.samples.spin', 'vcl.shadowwnd',
    'vcl.sharecontract', 'vcl.shell.shellconsts', 'vcl.shell.shellctrls', 'vcl.shellanimations', 'vcl.skia', 'vcl.stdactnmenus',
    'vcl.stdactns', 'vcl.stdctrls', 'vcl.stdstyleactnctrls', 'vcl.styleapi', 'vcl.stylebitmap', 'vcl.styles', 'vcl.svcmgr',
    'vcl.sysstyles', 'vcl.tabnotbk', 'vcl.tabs', 'vcl.taskbar', 'vcl.themedactnctrls', 'vcl.themes', 'vcl.titlebarctrls', 'vcl.toolwin',
    'vcl.touch.gestureconsts', 'vcl.touch.gesturectrls', 'vcl.touch.gesturemgr', 'vcl.touch.gestures', 'vcl.touch.keyboard',
    'vcl.touch.keyboardtypes', 'vcl.valedit', 'vcl.vdbconsts', 'vcl.virtualimage', 'vcl.virtualimagelist', 'vcl.wicimageinit',
    'vcl.windowsstore', 'vcl.winhelpviewer', 'vcl.winxcalendars', 'vcl.winxctrls', 'vcl.winxpanels', 'vcl.winxpickers', 'vcl.xpactnctrls',
    'vcl.xpman', 'vcl.xpstyleactnctrls', 'vclcom', 'vclshlctrls', 'vdbconsts', 'wbcomp', 'wbmconst', 'web.apacheapp', 'web.apacheconst',
    'web.apachehttp', 'web.autodisp', 'web.brkrconst', 'web.cgiapp', 'web.cgihttp', 'web.copyprsr', 'web.dbweb', 'web.dbxpressweb',
    'web.dsprod', 'web.httpapp', 'web.httpd20', 'web.httpd20impl', 'web.httpd22', 'web.httpd22impl', 'web.httpd24', 'web.httpd24impl',
    'web.httpdimpl', 'web.httpdmethods', 'web.httpparse', 'web.httpprod', 'web.reqfiles', 'web.reqmulti', 'web.utf8contentparser',
    'web.webbroker', 'web.webconst', 'web.webfiledispatcher', 'web.webreq', 'web.win.adsconst', 'web.win.adstypes', 'web.win.isapiapp',
    'web.win.isapihttp', 'web.win.isapithreadpool', 'webadapt', 'webauto', 'webbroker', 'webbrokersoap', 'webbrowserex', 'webcat',
    'webcntxt', 'webcomp', 'webconst', 'webcontnrs', 'webdisp', 'webfact', 'webform', 'weblib', 'webmodu', 'webnode', 'webreq',
    'webscript', 'webscript_tlb', 'webservexp', 'webservimp', 'websess', 'webusers', 'winapi.accctrl', 'winapi.aclapi', 'winapi.activex',
    'winapi.adoint', 'winapi.ai', 'winapi.applicationmodel', 'winapi.applicationmodel.background', 'winapi.applicationmodel.contacts',
    'winapi.applicationmodel.core', 'winapi.applicationmodel.datatransfer', 'winapi.asptlb', 'winapi.bluetooth', 'winapi.bluetoothle',
    'winapi.comadmin', 'winapi.commctrl', 'winapi.commdlg', 'winapi.commonnames', 'winapi.commontypes', 'winapi.comsvcs', 'winapi.cor',
    'winapi.corerror', 'winapi.corhdr', 'winapi.cpl', 'winapi.d2d1', 'winapi.d3d10', 'winapi.d3d10_1', 'winapi.d3d11', 'winapi.d3d11_1',
    'winapi.d3d11_2', 'winapi.d3d11_3', 'winapi.d3d11on12', 'winapi.d3d11sdklayers', 'winapi.d3d11shader', 'winapi.d3d11shadertracing',
    'winapi.d3d12', 'winapi.d3d12sdklayers', 'winapi.d3d12shader', 'winapi.d3dcommon', 'winapi.d3dcompiler', 'winapi.d3dx10',
    'winapi.d3dx8', 'winapi.d3dx9', 'winapi.datart', 'winapi.ddeml', 'winapi.devices', 'winapi.devices.alljoyn',
    'winapi.devices.bluetooth', 'winapi.devices.bluetooth.advertisement', 'winapi.devices.enumeration', 'winapi.devices.geolocation',
    'winapi.devices.midi', 'winapi.devices.pointofservice', 'winapi.devices.scanners', 'winapi.devices.sensors', 'winapi.devices.sms',
    'winapi.direct3d', 'winapi.direct3d.pkghelper', 'winapi.direct3d8', 'winapi.direct3d9', 'winapi.directdraw', 'winapi.directinput',
    'winapi.directmusic', 'winapi.directplay8', 'winapi.directshow9', 'winapi.directsound', 'winapi.dlgs', 'winapi.dwmapi',
    'winapi.dx7todx8', 'winapi.dxdiag', 'winapi.dxfile', 'winapi.dxgi', 'winapi.dxgi1_2', 'winapi.dxgi1_3', 'winapi.dxgi1_4',
    'winapi.dxgiformat', 'winapi.dxgitype', 'winapi.dxtypes', 'winapi.edgeutils', 'winapi.flatsb', 'winapi.foundation',
    'winapi.foundation.collections', 'winapi.functiondiscovery', 'winapi.gaming', 'winapi.gdipapi', 'winapi.gdipobj', 'winapi.gdiputil',
    'winapi.globalization', 'winapi.graphicsrt', 'winapi.hstringiterables', 'winapi.imagehlp', 'winapi.imm', 'winapi.ipexport',
    'winapi.iphlpapi', 'winapi.iprtrmib', 'winapi.iptypes', 'winapi.isapi', 'winapi.isapi2', 'winapi.knownfolders', 'winapi.locationapi',
    'winapi.lzexpand', 'winapi.management', 'winapi.manipulations', 'winapi.mapi', 'winapi.media', 'winapi.media.devices',
    'winapi.media.mediaproperties', 'winapi.messages', 'winapi.microsoft.commontypes', 'winapi.microsoft.foundation',
    'winapi.microsoft.graphicsrt', 'winapi.microsoft.ui', 'winapi.microsoft.ui.composition', 'winapi.microsoft.ui.dispatching',
    'winapi.microsoft.ui.input', 'winapi.microsoft.ui.text', 'winapi.microsoft.ui.xaml', 'winapi.microsoft.ui.xaml.controlsrt',
    'winapi.microsoft.ui.xaml.media', 'winapi.microsoft.web.webview2', 'winapi.mlang', 'winapi.mmsystem', 'winapi.msctf',
    'winapi.msctf.pkghelper', 'winapi.mshtmhst', 'winapi.msinkaut', 'winapi.msinkaut15', 'winapi.msxml', 'winapi.msxmlintf', 'winapi.mtx',
    'winapi.multimon', 'winapi.nb30', 'winapi.networking', 'winapi.networking.connectivity', 'winapi.networking.networkoperators',
    'winapi.networking.proximity', 'winapi.networking.pushnotifications', 'winapi.networking.sockets', 'winapi.networking.vpn',
    'winapi.objectarray', 'winapi.ole2', 'winapi.oleacc', 'winapi.olectl', 'winapi.oledb', 'winapi.oledlg', 'winapi.opengl',
    'winapi.opengl.pkghelper', 'winapi.openglext', 'winapi.peninputpanel', 'winapi.penwin', 'winapi.perception',
    'winapi.portabledevicetypes', 'winapi.propkey', 'winapi.propsys', 'winapi.psapi', 'winapi.qos', 'winapi.regstr', 'winapi.richedit',
    'winapi.rtscom', 'winapi.security', 'winapi.security.credentials', 'winapi.security.cryptography', 'winapi.sensors',
    'winapi.sensorsapi', 'winapi.servicesrt', 'winapi.servicesrt.store', 'winapi.shellapi', 'winapi.shellscaling', 'winapi.shfolder',
    'winapi.shlobj', 'winapi.shlwapi', 'winapi.storage', 'winapi.storage.streams', 'winapi.structuredquery',
    'winapi.structuredquerycondition', 'winapi.systemrt', 'winapi.tlhelp32', 'winapi.tpcshrd', 'winapi.ui', 'winapi.ui.composition',
    'winapi.ui.core', 'winapi.ui.input', 'winapi.ui.input.inking', 'winapi.ui.notifications', 'winapi.ui.text', 'winapi.ui.viewmanagement',
    'winapi.ui.webui', 'winapi.ui.xaml', 'winapi.ui.xaml.controlsrt', 'winapi.ui.xaml.media', 'winapi.urlmon', 'winapi.userenv',
    'winapi.uxtheme', 'winapi.vulkan', 'winapi.wbem', 'winapi.webrt', 'winapi.webview2', 'winapi.wincodec', 'winapi.wincred',
    'winapi.windows', 'winapi.windows.pkghelper', 'winapi.windowsstore', 'winapi.winhttp', 'winapi.wininet', 'winapi.winrt',
    'winapi.winrt.utils', 'winapi.winrtmetadata', 'winapi.winsafer', 'winapi.winsock', 'winapi.winsock2', 'winapi.winspool',
    'winapi.winsvc', 'winapi.wmf9', 'winapi.wtsapi32', 'windows', 'winhelpviewer', 'wininet', 'winsock', 'winspool', 'winsvc', 'word2000',
    'word2010', 'wordxp', 'wsdlbind', 'wsdlintf', 'wsdlitems', 'wsdlnode', 'wsdlpub', 'wsdlsoap', 'xml.adomxmldom', 'xml.dtdschema',
    'xml.internal.abnfutils', 'xml.internal.adomcore_4_3', 'xml.internal.codecutilswin32', 'xml.internal.encodingutils',
    'xml.internal.langutils', 'xml.internal.obufferedstreams', 'xml.internal.omnixml', 'xml.internal.omnixmlxpath',
    'xml.internal.otextreadwrite', 'xml.internal.parserutilswin32', 'xml.internal.treeutils', 'xml.internal.uriutils',
    'xml.internal.widestringutils', 'xml.internal.xmlinputsource', 'xml.internal.xmlrulesutils', 'xml.omnixmldom', 'xml.win.msxmldom',
    'xml.xdrschema', 'xml.xmlconst', 'xml.xmldatatoschema', 'xml.xmldoc', 'xml.xmldom', 'xml.xmlinifile', 'xml.xmlintf', 'xml.xmlschema',
    'xml.xmlschema99', 'xml.xmlschematags', 'xml.xmltransform', 'xml.xmlutil', 'xmlbindgen', 'xmlbrokr', 'xmldatatoschema', 'xmldoc',
    'xmldom', 'xmlintf', 'xmlschema', 'xmlschema99', 'xmlschematags', 'xmltestrunner', 'xmlutil', 'xmlxform', 'xsbuiltins', 'xslprod',
    'zlib', 'zlibconst');

  InnoSetupUnits: array[0..18] of string = (
    'pathfunc', 'safedllpath', 'setupldr', 'setupent', 'msgids', 'msgs', 'verinfo', 'redirfunc', 'cmnfunc2', 'instfunc',
    'int64em', 'xptheme', 'lzmadecompsmall', 'setuptypes', 'struct', 'fileclass', 'compress', 'md5', 'sha1');

var
  Shipped, ThirdParty: TDictionary<string, string>;

function CanonicalUnitName(const UnitName: string): string;
begin
  Result := LowerCase(Trim(UnitName));
end;

function LastUnitSegment(const UnitName: string): string;
var
  P: Integer;
begin
  Result := CanonicalUnitName(UnitName);
  P := LastDelimiter('.', Result);
  if P > 0 then Result := Copy(Result, P + 1, MaxInt);
end;

function IsDefaultName(const S: string): Boolean;
var
  Base: string;
  I: Integer;
begin
  Result := False;
  Base := '';
  if Copy(S, 1, 4) = 'unit' then Base := Copy(S, 5, MaxInt)
  else if Copy(S, 1, 7) = 'project' then Base := Copy(S, 8, MaxInt)
  else if Copy(S, 1, 4) = 'form' then Base := Copy(S, 5, MaxInt)
  else if Copy(S, 1, 10) = 'datamodule' then Base := Copy(S, 11, MaxInt)
  else Exit;
  if Base = '' then Exit(True);
  for I := 1 to Length(Base) do
    if not (Base[I] in ['0'..'9']) then Exit;
  Result := True;
end;

function IsDelphiLibraryUnit(const UnitName: string): Boolean;
begin
  Result := Shipped.ContainsKey(CanonicalUnitName(UnitName));
end;

function DelphiUnitOrigin(const UnitName: string; out Group: string): TDelphiUnitOrigin;
var
  Name, Last: string;
begin
  Group := '';
  Name := CanonicalUnitName(UnitName);
  if Shipped.ContainsKey(Name) then Exit(uoLibrary);
  Last := LastUnitSegment(Name);
  if ThirdParty.TryGetValue(Name, Group) or ThirdParty.TryGetValue(Last, Group) then Exit(uoThirdParty);
  if IsDefaultName(Last) then Exit(uoDefaultName);
  Result := uoUnknown;
end;

function DelphiUnitOriginText(Origin: TDelphiUnitOrigin): string;
begin
  case Origin of
    uoLibrary: Result := 'library (ships with Delphi)';
    uoThirdParty: Result := 'known third-party unit';
    uoDefaultName: Result := 'default IDE name';
  else
    Result := 'unknown';
  end;
end;

function DelphiLibraryUnitCount: Integer;
begin
  Result := Length(ShippedUnits);
end;

procedure Fill;
var
  I, P: Integer;
  Last: string;
begin
  Shipped := TDictionary<string, string>.Create;
  ThirdParty := TDictionary<string, string>.Create;
  for I := 0 to High(ShippedUnits) do
  begin
    Shipped.AddOrSetValue(ShippedUnits[I], '');
    // the older versions have no namespace: system.ioutils is known as ioutils there
    P := LastDelimiter('.', ShippedUnits[I]);
    if P > 0 then
    begin
      Last := Copy(ShippedUnits[I], P + 1, MaxInt);
      if not Shipped.ContainsKey(Last) then Shipped.Add(Last, '');
    end;
  end;
  for I := 0 to High(InnoSetupUnits) do
    if not Shipped.ContainsKey(InnoSetupUnits[I]) then ThirdParty.Add(InnoSetupUnits[I], 'Inno Setup');
end;

initialization
  Fill;

finalization
  ThirdParty.Free;
  Shipped.Free;

end.
