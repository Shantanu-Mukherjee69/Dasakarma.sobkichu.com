# Security Specification — Dasakarma.to.sobkichu.com

## 1. Data Invariants
1. **Default-Deny Catch-All**: Any collection or path not explicitly matched is denied for both read and write.
2. **PII Isolation**: `/users/{userId}` and `/orders/{orderId}` hold emails, phone numbers, and street addresses; `get` and `list` are strictly restricted to the authenticated owner (`ownerId == request.auth.uid` or `userId == request.auth.uid`).
3. **Verified Identity on Writes**: All writes require `request.auth != null && request.auth.token.email_verified == true`.
4. **Immutable Ownership & Timestamps**: `ownerId` / `authorId`, `productId`, `orderNumber`, `totalAmount`, and `createdAt` cannot be altered after creation. All `createdAt` and `updatedAt` timestamps must equal `request.time`.
5. **Terminal Order Locking**: Once an order reaches `'delivered'` or `'cancelled'`, no client update is permitted. Customers may only transition a non-terminal order to `'cancelled'`.
6. **Public Review Safety**: `/reviews/{reviewId}` contains zero PII and requires `isPublished == true` for public reads and `allow list` queries.

## 2. The "Dirty Dozen" Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Identity Spoofing on Order**: Authenticated user A creates `/orders/ord_1` with `ownerId: "user_B"`.
2. **Shadow Field Injection on Review**: User A creates `/reviews/rev_1` with valid fields plus ghost field `isAdminApproved: true`.
3. **Unverified Email Write**: User with `email_verified: false` attempts to create a cart item in `/cartItems/item_1`.
4. **Cross-User PII Read**: User B attempts `get` on `/orders/ord_owned_by_A` or `/users/user_A`.
5. **Blanket List Scraping**: User B queries `/orders` or `/cartItems` without `where('ownerId', '==', 'user_B')`.
6. **ID Poisoning**: User A attempts to write `/reviews/` with a 200-character junk document ID containing `$` and spaces.
7. **Timestamp Forgery**: User A creates `/reviews/rev_2` with backdated client timestamp `createdAt: Timestamp(2020-01-01)`.
8. **Rating Value Poisoning**: User A updates `/reviews/rev_1` setting `rating: 99` or `rating: "five"`.
9. **Terminal State Bypass**: User A updates a `'cancelled'` or `'delivered'` order back to `'confirmed'`.
10. **Price Tampering on Update**: User A updates `/orders/ord_1` modifying `totalAmount: 1` alongside `status: 'cancelled'`.
11. **Unbounded Array Exhaustion**: User A creates `/orders/ord_2` with `itemsSummary` containing 25 elements or non-string entries.
12. **Order Deletion Attempt**: User A attempts `delete` on `/orders/ord_1` to erase purchase audit history.
