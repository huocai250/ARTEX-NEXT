"use client";

import * as React from "react";

import { ChevronRightIcon, Loader2Icon, PaperclipIcon, PlusIcon } from "lucide-react";
import { toast } from "sonner";

import { AssetInterceptRulesEditor } from "@/components/asset-intercept-rules-editor";
import { DateSelect } from "@/components/date-select";
import { EMPTY_PROXY_ROUTE_DRAFT, type ProxyRouteDraft, ProxyRouteFields } from "@/components/proxy-route-selector";
import { TaskLLMProfileChain } from "@/components/task-llm-profile-chain";
import { TaskTemplateControls } from "@/components/task-template-controls";
import { TimeSelect } from "@/components/time-select";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Field, FieldDescription, FieldGroup, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  Sheet,
  SheetClose,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { taskError } from "@/i18n/task-runtime";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api, type ScheduleInput } from "@/lib/api";
import {
  type AssetInterceptRuleInput,
  type Company,
  type LLMProfile,
  MAX_TASK_REMARK_RUNES,
  MAX_TASK_WORKER_COUNT,
  type ProxyPoolEntry,
  parseWorkerCountInput,
  type Task,
  type TaskCategory,
} from "@/lib/types";

import { CategoryPicker, CompanyPicker, SourceTaskPicker } from "./task-pickers";
import { appendUploads, MAX_SOURCE_TASKS } from "./task-shared";

export function CreateTaskSheet({
  tasks,
  categories,
  onCreated,
  onCategoriesChanged,
}: {
  tasks: Task[];
  categories: TaskCategory[];
  onCreated: () => void;
  onCategoriesChanged: () => void;
}) {
  const { t: translate } = useLiveTranslation();
  const scheduleEnabledID = React.useId();
  const scheduleImmediateID = React.useId();
  const [open, setOpen] = React.useState(false);
  const [name, setName] = React.useState("");
  const [remark, setRemark] = React.useState("");
  const [categoryID, setCategoryID] = React.useState<number | undefined>(undefined);
  const [description, setDescription] = React.useState("");
  const [goal, setGoal] = React.useState("");
  const [selectedTemplateID, setSelectedTemplateID] = React.useState<number | null>(null);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [proxyPool, setProxyPool] = React.useState<ProxyPoolEntry[]>([]);
  const [proxyRoute, setProxyRoute] = React.useState<ProxyRouteDraft>(EMPTY_PROXY_ROUTE_DRAFT);
  const [sourceTaskIDs, setSourceTaskIDs] = React.useState<string[]>([]);
  const [companyIDs, setCompanyIDs] = React.useState<number[]>([]);
  const [llmProfileIDs, setLLMProfileIDs] = React.useState<string[]>([]);
  const [creating, setCreating] = React.useState(false);
  const [timeoutMin, setTimeoutMin] = React.useState(""); // 任务级超时(分钟);空/0 = 不限时
  const [noResultMin, setNoResultMin] = React.useState("");
  const [noResultCount, setNoResultCount] = React.useState("1");
  const [noResultSeverity, setNoResultSeverity] = React.useState<NonNullable<Task["no_result_min_severity"]>>("");
  const [heartbeatMin, setHeartbeatMin] = React.useState("10"); // planner 心跳(分钟);默认10,下限10(与后端一致)
  const [seedFirstIntent, setSeedFirstIntent] = React.useState(false); // 创建时下发种子意图,worker 免等首轮 planner 直接开跑;默认关闭,走标准先规划再执行
  const [shareGlobalAssets, setShareGlobalAssets] = React.useState(false);
  const [coverageEnabled, setCoverageEnabled] = React.useState(true); // 资产覆盖度功能;默认开。关闭=不计算/展示覆盖度、不累积范围、隐藏范围类工具(company 关联不受影响)
  const [workerCount, setWorkerCount] = React.useState(""); // 本任务 Worker 数;空/0=用全局默认
  const [interceptRules, setInterceptRules] = React.useState<AssetInterceptRuleInput[]>([]); // 任务级资产拦截规则(仅本任务生效,不进全局表)
  const [scheduleEnabled, setScheduleEnabled] = React.useState(false);
  const [schedule, setSchedule] = React.useState<ScheduleInput>({
    name: "",
    schedule_type: "weekly",
    end_date: "",
    weekdays: [6, 7],
    start_time: "18:00",
    end_time: "",
    task_ids: [],
    timezone_mode: "beijing",
    start_immediately: false,
  });
  // 方式1 文件上传:建任务前把文件暂存到 drafts/<draftId>/uploads/,拿回绝对路径追加进描述。
  const [uploading, setUploading] = React.useState(false);
  const [uploadCount, setUploadCount] = React.useState(0);
  const draftIdRef = React.useRef<string>("");
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const sheetContentRef = React.useRef<HTMLDivElement>(null);

  // load LLM profiles once for the create-task profile picker.
  React.useEffect(() => {
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => setProfiles([]));
    api
      .companies()
      .then(setCompanies)
      .catch(() => setCompanies([]));
    api
      .proxyPool()
      .then((res) => setProxyPool(res.entries ?? []))
      .catch(() => setProxyPool([]));
  }, []);

  // pickFiles uploads the chosen files into this draft's staging dir and appends their
  // absolute paths to the description; the task's agents open them by path via Read/Bash.
  async function pickFiles(files: FileList | null) {
    if (!files || files.length === 0) return;
    // crypto.randomUUID 仅在安全上下文可用(https/localhost);经 IP+http 访问时降级。
    if (!draftIdRef.current) {
      draftIdRef.current =
        globalThis.crypto?.randomUUID?.() ?? `d${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
    }
    setUploading(true);
    try {
      const r = await api.chatUpload("staging", draftIdRef.current, Array.from(files));
      setDescription((prev) => appendUploads(prev, r.attachments));
      setUploadCount((n) => n + r.attachments.length);
    } catch (e) {
      toast.error(translate("taskUI.uploadError", { message: taskError(e, translate) }));
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = ""; // allow re-picking the same file
    }
  }

  async function createTask() {
    if (!description.trim() || !goal.trim()) {
      toast.error(translate("taskUI.descriptionGoalRequired"));
      return;
    }
    if (sourceTaskIDs.length > MAX_SOURCE_TASKS) {
      toast.error(translate("taskUI.sourceTaskLimit", { count: MAX_SOURCE_TASKS }));
      return;
    }
    const workerCountNum = parseWorkerCountInput(workerCount);
    if (workerCountNum == null) {
      toast.error(translate("taskUI.invalidWorkers", { max: MAX_TASK_WORKER_COUNT }));
      return;
    }
    if (proxyRoute.mode === "proxy" && !proxyRoute.proxy_pool_id && !proxyRoute.proxy_url.trim()) {
      toast.error(translate("taskUI.proxyRequired"));
      return;
    }
    setCreating(true);
    try {
      const timeoutSec = Math.max(0, Math.floor(Number(timeoutMin) || 0)) * 60;
      const heartbeatSec = Math.max(10, Math.floor(Number(heartbeatMin) || 10)) * 60; // 下限 10min，与后端归一一致
      await api.createTask({
        name: name.trim(),
        remark: remark.trim(),
        categoryId: categoryID,
        description: description.trim(),
        goal: goal.trim(),
        llmProfileIds: llmProfileIDs.map(Number),
        sourceTaskIds: sourceTaskIDs,
        companyIds: companyIDs,
        timeoutSeconds: timeoutSec,
        noResultSeconds: Math.max(0, Math.floor((Number(noResultMin) || 0) * 60)),
        noResultMinFindings: Math.max(1, Math.floor(Number(noResultCount) || 1)),
        noResultMinSeverity: noResultSeverity,
        seedFirstIntent,
        planHeartbeatSeconds: heartbeatSec,
        coverageEnabled,
        shareGlobalAssets,
        workerCount: workerCountNum,
        schedule: scheduleEnabled
          ? { ...schedule, name: schedule.name.trim() || translate("taskUI.defaultSchedule"), task_ids: [] }
          : undefined,
        interceptRules: interceptRules
          .map((r) => ({ ...r, pattern: r.pattern.trim() }))
          .filter((r) => r.pattern !== ""),
        proxyRoute:
          proxyRoute.mode !== "inherit"
            ? {
                mode: proxyRoute.mode,
                proxy_pool_id: proxyRoute.mode === "proxy" ? proxyRoute.proxy_pool_id || undefined : undefined,
                proxy_url:
                  proxyRoute.mode === "proxy" && !proxyRoute.proxy_pool_id ? proxyRoute.proxy_url.trim() : undefined,
              }
            : undefined,
      });
      toast.success(translate("taskUI.taskCreated"));
      setName("");
      setRemark("");
      setCategoryID(undefined);
      setDescription("");
      setGoal("");
      setSelectedTemplateID(null);
      setSourceTaskIDs([]);
      setCompanyIDs([]);
      setLLMProfileIDs([]);
      setTimeoutMin("");
      setNoResultMin("");
      setNoResultCount("1");
      setNoResultSeverity("");
      setHeartbeatMin("10");
      setSeedFirstIntent(false);
      setCoverageEnabled(true);
      setShareGlobalAssets(false);
      setWorkerCount("");
      setInterceptRules([]);
      setProxyRoute(EMPTY_PROXY_ROUTE_DRAFT);
      setScheduleEnabled(false);
      setSchedule({
        name: translate("taskUI.defaultSchedule"),
        schedule_type: "weekly",
        end_date: "",
        weekdays: [6, 7],
        start_time: "18:00",
        end_time: "",
        task_ids: [],
        timezone_mode: "beijing",
        start_immediately: false,
      });
      setUploadCount(0);
      draftIdRef.current = "";
      setOpen(false);
      onCreated();
    } catch (e) {
      toast.error(translate("taskUI.createError", { message: taskError(e, translate) }));
    } finally {
      setCreating(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger asChild>
        <Button size="sm">
          <PlusIcon /> {translate("taskUI.newTask")}
        </Button>
      </SheetTrigger>
      {/* 45vw 宽的右侧抽屉:整屏高度可滚动,长表单不再受弹窗高度限制。窄屏退化为全宽。
            内容为 flex 列:头/脚固定,中间字段区 flex-1 独立滚动。 */}
      <SheetContent
        ref={sheetContentRef}
        side="right"
        className="w-full! max-w-none! gap-0 p-0 sm:w-[45vw]! sm:max-w-[45vw]!"
      >
        <SheetHeader className="border-b p-6">
          <SheetTitle>{translate("taskUI.newTask")}</SheetTitle>
          <SheetDescription>{translate("taskUI.newTaskHelp")}</SheetDescription>
        </SheetHeader>

        <div className="flex-1 overflow-y-auto p-6">
          <div className="grid gap-5">
            <TaskTemplateControls
              description={description}
              goal={goal}
              remark={remark}
              categoryID={categoryID}
              interceptRules={interceptRules}
              workerCount={workerCount}
              selectedTemplateID={selectedTemplateID}
              onSelectedTemplateIDChange={setSelectedTemplateID}
              onApply={(template) => {
                setDescription(template.description);
                setGoal(template.goal);
                setRemark(template.remark ?? "");
                setCategoryID(template.category_id ?? undefined);
                setInterceptRules(template.intercept_rules ?? []);
                setWorkerCount(template.worker_count ? String(template.worker_count) : "");
                setUploadCount(0);
              }}
              portalContainer={sheetContentRef}
            />
            <div className="grid gap-2">
              <Label htmlFor="name">{translate("taskUI.nameOptional")}</Label>
              <Input
                id="name"
                placeholder={translate("taskUI.nameExample")}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="remark">{translate("taskUI.remarkOptional")}</Label>
              <Textarea
                id="remark"
                className="min-h-20"
                maxLength={MAX_TASK_REMARK_RUNES}
                placeholder={translate("taskUI.remarkExample")}
                value={remark}
                onChange={(e) => setRemark(e.target.value)}
              />
            </div>
            <Field>
              <FieldLabel htmlFor="task-category">{translate("taskUI.category")}</FieldLabel>
              <CategoryPicker
                categories={categories}
                value={categoryID}
                onValueChange={setCategoryID}
                onCategoryCreated={onCategoriesChanged}
                portalContainer={sheetContentRef}
              />
              <FieldDescription>{translate("taskUI.categoryHelp")}</FieldDescription>
            </Field>
            <FieldSet>
              <FieldLegend>{translate("taskUI.scheduleOptional")}</FieldLegend>
              <label htmlFor={scheduleEnabledID} className="flex items-center gap-2 text-sm">
                <Checkbox
                  id={scheduleEnabledID}
                  checked={scheduleEnabled}
                  onCheckedChange={(v) => setScheduleEnabled(!!v)}
                />
                {translate("taskUI.scheduleEnable")}
              </label>
              {scheduleEnabled && (
                <FieldGroup className="rounded-lg border p-3">
                  <Field>
                    <FieldLabel>{translate("taskUI.scheduleName")}</FieldLabel>
                    <Input
                      placeholder={translate("taskUI.defaultSchedule")}
                      value={schedule.name}
                      onChange={(e) => setSchedule({ ...schedule, name: e.target.value })}
                    />
                  </Field>
                  <div className="grid grid-cols-2 gap-3">
                    <Field>
                      <FieldLabel>{translate("taskUI.rule")}</FieldLabel>
                      <Select
                        value={schedule.schedule_type}
                        onValueChange={(value) =>
                          setSchedule({
                            ...schedule,
                            schedule_type: value as ScheduleInput["schedule_type"],
                          })
                        }
                      >
                        <SelectTrigger className="h-10 w-full bg-background">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="weekly">{translate("taskUI.weekly")}</SelectItem>
                          <SelectItem value="once">{translate("taskUI.once")}</SelectItem>
                        </SelectContent>
                      </Select>
                    </Field>
                    <Field>
                      <FieldLabel>{translate("taskUI.timezone")}</FieldLabel>
                      <Select
                        value={schedule.timezone_mode}
                        onValueChange={(value) =>
                          setSchedule({
                            ...schedule,
                            timezone_mode: value as ScheduleInput["timezone_mode"],
                          })
                        }
                      >
                        <SelectTrigger className="h-10 w-full bg-background">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="beijing">{translate("taskUI.beijing")}</SelectItem>
                          <SelectItem value="system">{translate("taskUI.systemTimezone")}</SelectItem>
                        </SelectContent>
                      </Select>
                    </Field>
                  </div>
                  {schedule.schedule_type === "once" ? (
                    <div className="grid grid-cols-2 gap-3">
                      <Field>
                        <FieldLabel>{translate("taskUI.startDate")}</FieldLabel>
                        <DateSelect
                          value={schedule.run_date ?? ""}
                          onValueChange={(value) => setSchedule({ ...schedule, run_date: value })}
                          aria-label={translate("taskUI.startDate")}
                        />
                      </Field>
                      <Field>
                        <FieldLabel>{translate("taskUI.endDateOptional")}</FieldLabel>
                        <DateSelect
                          value={schedule.end_date ?? ""}
                          onValueChange={(value) => setSchedule({ ...schedule, end_date: value })}
                          optional
                          placeholder={translate("taskUI.noEndDate")}
                          aria-label={translate("taskUI.endDateAccessible")}
                        />
                      </Field>
                    </div>
                  ) : (
                    <Field>
                      <FieldLabel>{translate("taskUI.weekdays")}</FieldLabel>
                      <Input
                        value={(schedule.weekdays ?? []).join(",")}
                        onChange={(e) =>
                          setSchedule({
                            ...schedule,
                            weekdays: e.target.value
                              .split(",")
                              .map(Number)
                              .filter((n) => n >= 1 && n <= 7),
                          })
                        }
                        placeholder={translate("taskUI.weekdaysExample")}
                      />
                    </Field>
                  )}
                  <div className="grid grid-cols-2 gap-3">
                    <Field>
                      <FieldLabel>{translate("taskUI.startTime")}</FieldLabel>
                      <TimeSelect
                        value={schedule.start_time}
                        onValueChange={(value) => setSchedule({ ...schedule, start_time: value })}
                        aria-label={translate("taskUI.startTime")}
                      />
                    </Field>
                    <Field>
                      <FieldLabel>{translate("taskUI.endTimeOptional")}</FieldLabel>
                      <TimeSelect
                        value={schedule.end_time ?? ""}
                        onValueChange={(value) => setSchedule({ ...schedule, end_time: value })}
                        optional
                        aria-label={translate("taskUI.endTimeAccessible")}
                      />
                    </Field>
                  </div>
                  <label htmlFor={scheduleImmediateID} className="flex items-center gap-2 text-sm">
                    <Checkbox
                      id={scheduleImmediateID}
                      checked={schedule.start_immediately}
                      onCheckedChange={(v) => setSchedule({ ...schedule, start_immediately: !!v })}
                    />
                    {translate("taskUI.startImmediately")}
                  </label>
                </FieldGroup>
              )}
            </FieldSet>
            <div className="grid gap-2">
              <Label htmlFor="description">{translate("taskUI.description")}</Label>
              <Textarea
                id="description"
                className="min-h-32"
                placeholder={translate("taskUI.descriptionExample")}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
              {/* 上传文件(可多选):暂存到 drafts/,把绝对路径追加进上方描述,worker 据此 Read/Bash 打开。 */}
              <div className="flex flex-wrap items-center gap-2">
                <input
                  ref={fileInputRef}
                  type="file"
                  multiple
                  className="hidden"
                  onChange={(e) => void pickFiles(e.target.files)}
                />
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => fileInputRef.current?.click()}
                  disabled={uploading}
                >
                  {uploading ? <Loader2Icon className="animate-spin" /> : <PaperclipIcon />}
                  {translate("taskUI.upload")}
                </Button>
                <span className="text-muted-foreground text-xs">
                  {uploadCount > 0
                    ? translate("taskUI.uploaded", { count: uploadCount })
                    : translate("taskUI.uploadHelp")}
                </span>
              </div>
            </div>
            <div className="grid gap-2">
              <Label htmlFor="goal">{translate("taskUI.goal")}</Label>
              <Textarea
                id="goal"
                className="min-h-32"
                placeholder={translate("taskUI.goalExample")}
                value={goal}
                onChange={(e) => setGoal(e.target.value)}
              />
            </div>
            <Field>
              <div className="flex items-center gap-2">
                <Checkbox
                  id="share-global-assets"
                  checked={shareGlobalAssets}
                  onCheckedChange={(checked) => setShareGlobalAssets(checked === true)}
                />
                <Label htmlFor="share-global-assets">{translate("taskUI.shareGlobal")}</Label>
              </div>
              <FieldDescription>{translate("taskUI.shareGlobalHelp")}</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="source-tasks">{translate("taskUI.linkedTasks")}</FieldLabel>
              <SourceTaskPicker
                tasks={tasks}
                value={sourceTaskIDs}
                onValueChange={setSourceTaskIDs}
                portalContainer={sheetContentRef}
              />
              <FieldDescription>{translate("taskUI.sourceHelp", { count: MAX_SOURCE_TASKS })}</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="task-companies">{translate("taskUI.companyScope")}</FieldLabel>
              <CompanyPicker
                companies={companies}
                value={companyIDs}
                onValueChange={setCompanyIDs}
                portalContainer={sheetContentRef}
              />
              <FieldDescription>{translate("taskUI.companyScopeHelp")}</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="task-intercept-rules">{translate("taskUI.interceptOptional")}</FieldLabel>
              <AssetInterceptRulesEditor value={interceptRules} onChange={setInterceptRules} />
              <FieldDescription>{translate("taskUI.interceptHelp")}</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="llm-profiles">{translate("taskUI.llmChain")}</FieldLabel>
              <TaskLLMProfileChain
                profiles={profiles}
                value={llmProfileIDs}
                onValueChange={setLLMProfileIDs}
                inputId="llm-profiles"
                portalContainer={sheetContentRef}
              />
              <FieldDescription>{translate("taskUI.llmChainHelp")}</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="task-create-proxy-mode">{translate("taskUI.proxy")}</FieldLabel>
              <ProxyRouteFields
                value={proxyRoute}
                onChange={setProxyRoute}
                proxyPool={proxyPool}
                idPrefix="task-create-proxy"
              />
              <FieldDescription>{translate("taskUI.proxyHelp")}</FieldDescription>
            </Field>

            {/* 高级参数默认折叠:超时/心跳/首个意图,展开才占空间,常用路径保持清爽。 */}
            <Collapsible>
              <CollapsibleTrigger className="group flex w-full items-center gap-2 border-t pt-4 text-sm font-medium">
                <ChevronRightIcon className="text-muted-foreground size-4 transition-transform group-data-[state=open]:rotate-90" />
                {translate("taskUI.advanced")}
                <span className="text-muted-foreground ml-auto text-xs font-normal">
                  {translate("taskUI.advancedSummary")}
                </span>
              </CollapsibleTrigger>
              <CollapsibleContent className="grid gap-5 pt-5">
                <div className="grid gap-2">
                  <Label htmlFor="timeout-min">{translate("taskUI.timeoutOptional")}</Label>
                  <Input
                    id="timeout-min"
                    type="number"
                    min={0}
                    className="w-40"
                    placeholder={translate("taskUI.noTimeout")}
                    value={timeoutMin}
                    onChange={(e) => setTimeoutMin(e.target.value)}
                  />
                  <p className="text-muted-foreground text-xs">{translate("taskUI.timeoutHelp")}</p>
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="no-result-min">{translate("taskUI.noResultOptional")}</Label>
                  <Input
                    id="no-result-min"
                    type="number"
                    min={0}
                    className="w-40"
                    placeholder="120"
                    value={noResultMin}
                    onChange={(e) => setNoResultMin(e.target.value)}
                  />
                  <p className="text-muted-foreground text-xs">{translate("taskUI.noResultHelp")}</p>
                </div>
                {Number(noResultMin) > 0 && (
                  <div className="grid grid-cols-2 gap-4">
                    <div className="grid gap-2">
                      <Label htmlFor="no-result-count">{translate("taskUI.noResultCount")}</Label>
                      <Input
                        id="no-result-count"
                        type="number"
                        min={1}
                        step={1}
                        value={noResultCount}
                        onChange={(e) => setNoResultCount(e.target.value)}
                      />
                    </div>
                    <div className="grid gap-2">
                      <Label htmlFor="no-result-severity">{translate("taskUI.noResultSeverity")}</Label>
                      <Select
                        value={noResultSeverity || "any"}
                        onValueChange={(v) =>
                          setNoResultSeverity((v === "any" ? "" : v) as NonNullable<Task["no_result_min_severity"]>)
                        }
                      >
                        <SelectTrigger id="no-result-severity">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="any">{translate("taskUI.noResultAnySeverity")}</SelectItem>
                          <SelectItem value="low">{translate("taskUI.noResultLow")}</SelectItem>
                          <SelectItem value="medium">{translate("taskUI.noResultMedium")}</SelectItem>
                          <SelectItem value="high">{translate("taskUI.noResultHigh")}</SelectItem>
                          <SelectItem value="critical">{translate("taskUI.noResultCritical")}</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  </div>
                )}
                <div className="grid gap-2">
                  <Label htmlFor="heartbeat-min">{translate("taskUI.heartbeat")}</Label>
                  <Input
                    id="heartbeat-min"
                    type="number"
                    min={10}
                    className="w-40"
                    placeholder={translate("taskUI.defaultTen")}
                    value={heartbeatMin}
                    onChange={(e) => setHeartbeatMin(e.target.value)}
                  />
                  <p className="text-muted-foreground text-xs">{translate("taskUI.heartbeatHelp")}</p>
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="worker-count">{translate("taskUI.workerCount")}</Label>
                  <Input
                    id="worker-count"
                    type="number"
                    min={0}
                    max={MAX_TASK_WORKER_COUNT}
                    className="w-40"
                    placeholder={translate("taskUI.globalDefault")}
                    value={workerCount}
                    onChange={(e) => setWorkerCount(e.target.value)}
                  />
                  <p className="text-muted-foreground text-xs">{translate("taskUI.workerCountHelp")}</p>
                </div>
                <div className="grid gap-2">
                  <label htmlFor="seed-first-intent" className="flex items-center gap-2 text-sm">
                    <Checkbox
                      id="seed-first-intent"
                      checked={seedFirstIntent}
                      onCheckedChange={(v) => setSeedFirstIntent(!!v)}
                    />
                    {translate("taskUI.seedIntent")}
                  </label>
                  <p className="text-muted-foreground text-xs">{translate("taskUI.seedIntentHelp")}</p>
                </div>
                <div className="grid gap-2">
                  <label htmlFor="coverage-enabled" className="flex items-center gap-2 text-sm">
                    <Checkbox
                      id="coverage-enabled"
                      checked={coverageEnabled}
                      onCheckedChange={(v) => setCoverageEnabled(!!v)}
                    />
                    {translate("taskUI.coverage")}
                  </label>
                  <p className="text-muted-foreground text-xs">{translate("taskUI.coverageHelp")}</p>
                </div>
              </CollapsibleContent>
            </Collapsible>
          </div>
        </div>

        <SheetFooter className="flex-row justify-end gap-2 border-t p-4">
          <SheetClose asChild>
            <Button variant="outline">{translate("taskUI.cancel")}</Button>
          </SheetClose>
          <Button onClick={createTask} disabled={creating || uploading}>
            {creating && <Spinner data-icon="inline-start" />}
            {creating ? translate("taskUI.creating") : translate("taskUI.create")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
