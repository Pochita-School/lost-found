# Security Specification — 학교 분실물 찾아주기 (`lostItems`)

## 1. Data Invariants
1. **Zero PII Policy**: No personal information (names, phone numbers, student IDs, emails) may ever be stored in `/lostItems/{itemId}`. Allowed keys are strictly `['name', 'category', 'location', 'status', 'createdAt']`.
2. **Strict Enumerations**:
   - `category` MUST be one of `['전자기기', '충전기·케이블', '우산', '학용품', '기타']`.
   - `status` MUST be `'보관중'` on creation, and may ONLY transition once to `'반환완료'` on update.
3. **Immutable Metadata**: `name`, `category`, `location`, and `createdAt` cannot be modified after creation.
4. **Temporal Integrity**: `createdAt` MUST equal `request.time` (server timestamp) upon creation.
5. **Bounded Strings & Path IDs**: `itemId` must match `^[a-zA-Z0-9_\-]+$` (<= 128 chars). `name` and `location` must be non-empty strings of length 1..100.
6. **Terminal State Locking & No Deletes**: Items with `status == '반환완료'` cannot be updated further, and documents in `lostItems` cannot be deleted via client SDKs.
7. **Bounded Queries**: List queries on `lostItems` must include a `limit` <= 100.

## 2. The "Dirty Dozen" Attack Payloads
1. **Shadow Field Injection on Create**: `{ name: "우산", category: "우산", location: "101호", status: "보관중", createdAt: serverTimestamp(), studentId: "20260001" }` -> `PERMISSION_DENIED` (blocked by `keys().hasOnly`).
2. **Invalid Initial Status**: `{ name: "우산", category: "우산", location: "101호", status: "반환완료", createdAt: serverTimestamp() }` -> `PERMISSION_DENIED`.
3. **Client-Spoofed Timestamp**: `{ name: "우산", category: "우산", location: "101호", status: "보관중", createdAt: Timestamp.fromDate(new Date('2020-01-01')) }` -> `PERMISSION_DENIED`.
4. **Oversized Item Name (1KB+)**: `{ name: "a".repeat(200), category: "기타", location: "101호", status: "보관중", createdAt: serverTimestamp() }` -> `PERMISSION_DENIED`.
5. **Empty Item Name**: `{ name: "", category: "기타", location: "101호", status: "보관중", createdAt: serverTimestamp() }` -> `PERMISSION_DENIED`.
6. **Invalid Category Enum**: `{ name: "지갑", category: "현금", location: "101호", status: "보관중", createdAt: serverTimestamp() }` -> `PERMISSION_DENIED`.
7. **Poisoned Document ID**: `setDoc(doc(db, 'lostItems', 'bad$id!@#'), ...)` -> `PERMISSION_DENIED` (`isValidId` check).
8. **Mutating Item Name on Update**: `updateDoc(ref, { name: "다른물품", status: "반환완료" })` -> `PERMISSION_DENIED` (`affectedKeys().hasOnly(['status'])` and immutability).
9. **Reverting Terminal State**: Updating an item whose `status == '반환완료'` back to `'보관중'` -> `PERMISSION_DENIED` (Terminal State Locking).
10. **Type Poisoning on Update**: `updateDoc(ref, { status: true })` -> `PERMISSION_DENIED` (`isValidLostItem` checks string + enum).
11. **Client Delete Attempt**: `deleteDoc(ref)` -> `PERMISSION_DENIED` (`allow delete: if false`).
12. **Unbounded Collection Scrape**: `getDocs(collection(db, 'lostItems'))` without `limit <= 100` -> `PERMISSION_DENIED` (or unauthorized collection access `/users/1` -> `PERMISSION_DENIED` by global catch-all).
