export const catalogPath = '/api/public/catalog-page';

export const catalogBody = JSON.stringify({
  Items: [
    { cat: 'FIXTURE_CATEGORY', desc: 'FIXTURE_DESCRIPTION', id: 754193, img: '/FIXTURE_IMAGE', price: 97.25,
      title: 'FIXTURE_PRODUCT', variants: [{ title: 'FIXTURE_VARIANT' }, { title: 'FIXTURE_VARIANT' }],
      customerId: 274193, email: 'person@example.invalid', private: { title: 'FIXTURE_PRIVATE' },
      password: 'lab_catalog_password', sk_test_ALPHABET123456: 'fake key', rolloutEnabled: 'ghp_ALPHABET123456789' },
    { cat: 'FIXTURE_CATEGORY', desc: 'FIXTURE_DESCRIPTION', id: 754194, img: '/FIXTURE_IMAGE', price: 21.5, title: 'FIXTURE_PRODUCT' },
  ],
  LastEvaluatedKey: { id: 'FIXTURE_PRIVATE_CURSOR', token: 'lab_catalog_token' },
  pagination: { hasMore: true, pageSize: 2 },
  opaqueDynamicMemberK3f0Z: { title: 'FIXTURE_DYNAMIC' },
});

export const catalogScript = [
  'function filterCatalog(Items, category) { return Items.filter(item => item.cat === category); }',
  'async function loadNextPage() { const page = await fetch("' + catalogPath + '"); return page.json(); }',
  'function filterCustomerAccount() { return false; }',
  'function sk_test_ALPHABET123456() { return false; }',
  'void loadNextPage().then(page => filterCatalog(page.Items, "FIXTURE_CATEGORY"));',
].join('\n');

export const catalogPaths = ['$.Items', '$.Items[].cat', '$.Items[].desc', '$.Items[].id', '$.Items[].img',
  '$.Items[].price', '$.Items[].title', '$.Items[].variants[].title', '$.LastEvaluatedKey', '$.pagination.hasMore'];
