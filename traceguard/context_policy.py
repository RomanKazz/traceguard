"""Scoped application permissions, separate from behavioral suspicion and enforcement."""
from dataclasses import dataclass
from .model import ACTIONS, SHA256_RE, FileEvent, windows_path
from .policy import is_within


@dataclass(frozen=True)
class Grant:
    image_sha256: str
    root: str
    actions: frozenset


@dataclass(frozen=True)
class ContextPolicy:
    protected_roots: tuple
    grants: tuple

    @classmethod
    def from_dict(cls, raw):
        if not isinstance(raw, dict) or raw.get('schema_version') != 1:
            raise ValueError('Expected context policy schema 1')
        roots = raw.get('protected_roots')
        if not isinstance(roots, list) or not roots:
            raise ValueError('Nonempty protected roots required')
        roots = tuple(windows_path(r) for r in roots)
        if len(set(roots)) != len(roots): raise ValueError('Duplicate protected roots')
        grants = raw.get('grants', [])
        if not isinstance(grants, list): raise ValueError('Grants must be a list')
        parsed = []
        for grant in grants:
            if not isinstance(grant, dict): raise ValueError('Invalid grant')
            digest = grant.get('image_sha256')
            actions = grant.get('actions')
            if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
                raise ValueError('Grant requires SHA-256, not an executable name')
            root = windows_path(grant['root'])
            if not any(is_within(root, r) for r in roots):
                raise ValueError('Grant root must be within protected scope')
            if not isinstance(actions, list) or not actions or any(not isinstance(a, str) or a not in ACTIONS for a in actions):
                raise ValueError('Grant actions must be supported operations')
            if len(set(actions)) != len(actions): raise ValueError('Duplicate grant actions')
            parsed.append(Grant(digest.lower(), root, frozenset(actions)))
        if len(set(parsed)) != len(parsed): raise ValueError('Duplicate grants')
        return cls(roots, tuple(parsed))

    def assess(self, event: FileEvent, behavior_alert=False):
        """image_sha256 is upstream identity evidence, never derived from basename here."""
        if type(behavior_alert) is not bool: raise ValueError('Behavior flag must be Boolean')
        affected = list(dict.fromkeys([event.path] + ([event.target_path] if event.target_path else [])))
        protected = [p for p in affected if any(is_within(p, root) for root in self.protected_roots)]
        result = dict(process_instance=event.process_instance, image_path=event.image_path,
                      action=event.action, affected_protected_paths=protected,
                      behavior_alert=behavior_alert, operation_result=event.success,
                      enforcement='none')
        if not protected:
            return dict(result, authorization='out_of_scope', disposition='out_of_scope')
        if event.success is False:
            return dict(result, authorization='not_assessed_failed_operation', disposition='failed_operation')
        if event.image_sha256 is None:
            authorization = 'unknown_identity'
            denied = []
        else:
            denied = [p for p in protected if not any(g.image_sha256 == event.image_sha256
                       and event.action in g.actions and is_within(p, g.root) for g in self.grants)]
            authorization = 'denied' if denied else 'allowed'
        # A grant cannot suppress suspicion or manufacture a successful operation.
        if event.success is None:
            disposition = 'operation_result_unknown'
        elif authorization == 'denied':
            disposition = 'unauthorized_change'
        elif authorization == 'unknown_identity':
            disposition = 'identity_and_behavior_review' if behavior_alert else 'identity_required'
        else:
            disposition = 'authorized_behavior_review' if behavior_alert else 'authorized_activity'
        return dict(result, authorization=authorization, denied_paths=denied, disposition=disposition)
