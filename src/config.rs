use std::sync::Arc;
use rcode_config_contract::{ApplyTiming, BindingRegistry, DisclosurePolicy, FactDeclaration, FactKey, FieldAbsent, FieldDeclaration, FieldKey, FieldNull, FieldPath, InputDeclaration, OwnerDeclaration, PartialSection, PersistenceSensitivity, SectionAbsent, SectionNull, UnknownFields};
use rcode_core::{BoxFuture, ConfigDiagnostic, ConfigResolutionContext, ConfigSnapshot, ConfigValidationPayload, CoreError, CoreResult, HookOutcome, Scope, HOOK_CONFIG_VALIDATE};
use serde::{Deserialize, Serialize};

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Config {
    /// Overrides the default public client ID for new device logins.
    pub(crate) device_client_id: Option<String>,
    pub(crate) active_providers: Vec<String>,
}

pub(crate) fn parse(snapshot: &ConfigSnapshot) -> CoreResult<Config> {
    let config = snapshot.section::<Config>(crate::NAMESPACE)
        .map_err(|_| CoreError::Config("openai_codex: invalid configuration".into()))?
        .unwrap_or_default();
    if config.device_client_id.as_ref().is_some_and(|id| id.trim().is_empty()) || config.active_providers.iter().any(|id| id.is_empty()) {
        return Err(CoreError::Config("openai_codex: client and provider IDs must be nonempty".into()));
    }
    Ok(config)
}

fn validate<'a>(_: &'a Scope, payload: &'a mut ConfigValidationPayload) -> BoxFuture<'a, CoreResult<HookOutcome>> {
    Box::pin(async move {
        if parse(&payload.candidate).is_err() {
            payload.rejection_reason = Some(ConfigDiagnostic::new(crate::NAMESPACE, "", "invalid_section", "check the openai_codex settings"));
            return Ok(HookOutcome::ShortCircuit);
        }
        Ok(HookOutcome::Continue)
    })
}

const SECTION: FieldKey = FieldKey::new("section");
const DEVICE: FieldKey = FieldKey::new("device_client_id");
const ACTIVE: FieldKey = FieldKey::new("active_providers");
const DEFAULT: FactKey<Config> = FactKey::new("openai_codex.default");
const VALUE: FactKey<Config> = FactKey::new("openai_codex.value");

pub(crate) fn register(scope: &Scope) -> CoreResult<()> {
    parse(&scope.config())?;
    scope.hooks().register(&HOOK_CONFIG_VALIDATE, 0, validate)?;
    let registry = scope.get_or_init_service(|| Arc::new(BindingRegistry::new()));
    let field = |key, path| FieldDeclaration::new(key, path, VALUE.id(), Some(DEFAULT.id()), FieldAbsent::DefaultFact, FieldNull::Reject, ApplyTiming::NextUse, None, DisclosurePolicy::Withhold, PersistenceSensitivity::Ordinary);
    let owner = registry.register_owner(OwnerDeclaration::new(crate::NAMESPACE, crate::NAMESPACE, "openai_codex.validate", SectionAbsent::Defaults, SectionNull::Reject, PartialSection::FillFieldDefaults, UnknownFields::Reject, vec![
        field(SECTION, FieldPath::new(&["openai_codex"])),
        field(DEVICE, FieldPath::new(&["openai_codex", "device_client_id"])),
        field(ACTIVE, FieldPath::new(&["openai_codex", "active_providers"])),
    ]));
    owner.register_fact(FactDeclaration::new(DEFAULT, ConfigResolutionContext::new(None), [], [], |_, _| Ok(Config::default())))?;
    owner.register_fact(FactDeclaration::new(VALUE, ConfigResolutionContext::new(None), [SECTION], [InputDeclaration::required(DEFAULT)], |candidate, inputs| {
        candidate.with_raw_field(&SECTION, |document, _| match document.get(crate::NAMESPACE) {
            Some(value) => {
                let config: Config = serde_json::from_value(value.clone()).map_err(|_| CoreError::Config("openai_codex: invalid configuration".into()))?;
                if config.device_client_id.as_ref().is_some_and(|id| id.trim().is_empty()) || config.active_providers.iter().any(|id| id.is_empty()) { return Err(CoreError::Config("openai_codex: client and provider IDs must be nonempty".into())); }
                Ok(config)
            },
            None => inputs.get(&DEFAULT).map(|value| value.as_ref().clone()),
        })
    }))?;
    Ok(())
}
