// Prints the newest T3 Code nightly as shell assignments: TAG, VERSION, ZIP_URL, ZIP_SHA512.
// Usage: node release.mjs [tag]
const repo = "pingdotgg/t3code";
const headers = { Accept: "application/vnd.github+json", "User-Agent": "t3code-patched" };
if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;

const getJson = async (url) => {
  const response = await fetch(url, { headers });
  if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
  return response.json();
};

const requested = process.argv[2];
const release = requested
  ? await getJson(`https://api.github.com/repos/${repo}/releases/tags/${requested}`)
  : (await getJson(`https://api.github.com/repos/${repo}/releases?per_page=20`)).find(
      (candidate) =>
        candidate.prerelease &&
        !candidate.draft &&
        /-nightly\.\d{8}\.\d+$/.test(candidate.tag_name),
    );
if (!release) throw new Error("no nightly release found");

const manifestAsset = release.assets.find((asset) => asset.name === "nightly-mac.yml");
if (!manifestAsset) throw new Error(`${release.tag_name} has no nightly-mac.yml`);
const manifest = await (
  await fetch(manifestAsset.browser_download_url, {
    headers: { "User-Agent": headers["User-Agent"] },
  })
).text();

const version = /^version:\s*'?([^'\n]+)'?/m.exec(manifest)?.[1];
const entry = [...manifest.matchAll(/- url:\s*(\S+)\s*\n\s*sha512:\s*(\S+)/g)].find(([, url]) =>
  /-arm64\.zip$/.test(url),
);
if (!version || !entry)
  throw new Error(`${release.tag_name}: arm64 zip missing from nightly-mac.yml`);
const zipAsset = release.assets.find((asset) => asset.name === entry[1]);
if (!zipAsset) throw new Error(`${release.tag_name}: ${entry[1]} not attached`);

const quote = (value) => `'${String(value).replaceAll("'", "'\\''")}'`;
console.log(`TAG=${quote(release.tag_name)}`);
console.log(`VERSION=${quote(version)}`);
console.log(`ZIP_URL=${quote(zipAsset.browser_download_url)}`);
console.log(`ZIP_SHA512=${quote(entry[2])}`);
