# purple for WordPress

License keys and automatic updates for premium WordPress plugins and themes you sell yourself. Buyers enter their key
on a license page in wp-admin, each site takes one of the key's seats, and new versions arrive on WordPress's own
Updates screen. PHP 7.4+ and WordPress 5.6+. No other dependencies. MIT licensed.

## Add it to your plugin

[Download the library](https://usepurple.dev/download/purple-wordpress.zip), copy its `purple` folder into your plugin and
register your product when the plugin loads:

```php
require_once __DIR__ . '/purple/purple.php';

$my_plugin_license = UsePurple\WordPress\License::register( array(
	'product_id'  => 'prod_...',
	'public_keys' => array( 'YOUR_PUBLIC_KEY' ),
	'file'        => __FILE__,
) );

if ( $my_plugin_license->is_valid() ) {
	require __DIR__ . '/includes/premium.php';
}
```

The product ID is on the product's page in the dashboard, and the public key is under Settings, Developers, Signing
keys. The name, slug and version come from your plugin's header.

### With Composer

```sh
composer require usepurple/wordpress
```

Then load Composer's autoloader in place of `purple/purple.php`:

```php
require_once __DIR__ . '/vendor/autoload.php';
```

Ship the `vendor` folder inside your plugin's zip, since WordPress doesn't run Composer on your buyers' sites.

That adds:

- **A license page** under Settings (`{Name} License`) where the buyer activates, checks and deactivates their key,
  and a **License** link on the Plugins screen. While the site has no working license, its row on the Plugins screen
  says so.
- **A daily check** with purple. The last signed reply is saved, so the plugin keeps working through short outages, up
  to the offline grace set on the tier.
- **Updates on the Updates screen**, with release notes under View details and automatic updates if the buyer turns
  them on. Every download is checked against the SHA-256 purple sends before WordPress installs it.

## Themes

Register from your theme's `functions.php` with `'file' => __FILE__`. The license page goes under Appearance and
updates show for the theme.

## Options

| Option | What it does |
| --- | --- |
| `product_id` | Required. From the product's page. |
| `public_keys` | Required. Your workspace's public signing keys. |
| `file` | Required. Your plugin's main file, or your theme's `functions.php`. |
| `version`, `name`, `slug` | Read from your plugin or theme header when left out. |
| `menu` | Where the license page goes: `array( 'parent' => 'my-plugin', 'title' => 'License' )` to put it under your own menu, or `false` to show it yourself with `render_form()`. |
| `updates` | `false` if you deliver updates some other way. |
| `beta` | `true` shows a Beta versions switch when the product offers betas. |
| `trial` | `true` shows a Start free trial button for products with a trial turned on. One trial per site. |
| `key_constant` | The `wp-config.php` constant agencies can set to activate every site without typing the key. Default: your slug in capitals with `_LICENSE_KEY`, like `MY_PLUGIN_LICENSE_KEY`. |
| `network` | Multisite: one license for the whole network. On by default when the plugin is network-activated. |
| `capability` | Who can manage the license. Default `manage_options` (`manage_network_options` on a network). |
| `api_base` | Your own domain from Settings, Domain, if you connected one. |
| `anti_debug` | `true` makes strict checkpoints fail while a PHP debugger (Xdebug's step debugger, or phpdbg) is attached. Leave it off on your own development sites. |
| `auto_updates` | `true` turns on automatic updates for your plugin or theme when it's installed. Buyers can still turn them off, and that choice is kept. |
| `icons` | The icon on the Updates screen, like `array( '2x' => $url, '1x' => $url )`. Left out, files in your plugin's `assets` folder are used: `icon.svg`, `icon-256x256.png` and `icon-128x128.png`. `false` shows none. |
| `banners` | The banner under View details, like `array( 'high' => $url, 'low' => $url )`. Left out, `banner-1544x500.png` and `banner-772x250.png` in `assets` are used. `false` shows none. |

## Licensing by purple

[Licensing by purple](https://usepurple.dev/download/licensing-by-purple.zip) is the same library as a plugin you
install from the Plugins screen. It adds Settings, Licensing by purple, where you pick a plugin or theme on the site and
enter the product ID, public key and server address. The license page then shows on that settings page, and updates
come from purple, with no change to the plugin's code. `PURPLE_PRODUCT_ID`, `PURPLE_PUBLIC_KEY` and `PURPLE_API_BASE` in
`wp-config.php` win over the page and show as read-only there. A plugin that registers itself in code keeps its own
settings, and the page says so.

Use it on sites you run, to try purple, or for a plugin you can't change. To sell a plugin, build the library in, since
your buyers' sites won't have Licensing by purple and only your code can turn paid features on and off.

## Reading the license

| Call | Gives |
| --- | --- |
| `is_valid()` | Whether to turn on the paid features. Reads the saved reply, so it's fast on every page load. |
| `state()` | `valid`, `reason`, `message`, `offline`, `license` (the signed payload) and `valid_until`. |
| `has_feature( 'code' )` | Tier features you set in the dashboard. |
| `check_feature( 'code' )` | Asks purple at the moment a premium feature is used, with a fresh one-time code that purple signs back, so an old reply played back doesn't count. When purple can't be reached, the saved reply decides. It calls purple, so use it on the action itself (an export, a sync), not on every page load. |
| `verify( 'code' )` | Checks the saved signed reply again from scratch, and the feature when you pass one. Fast, so call it from several places that matter, not only once. |
| `checkpoint( 'name', 'code' )` | A check to place in many parts of your plugin, each with its own name. It needs a valid license (and the feature, when you pass one), and in each version about half of the names also need no debugger attached when `anti_debug` is on. Which half changes with every version, and again when you press Move the checkpoints now on the product's Tamper checks page. |
| `License::debugger_attached()` | Whether a PHP debugger is attached to this request. |
| `protected_value( 'name' )` | Protected content, sealed for this site. |
| `bundle()` | For a bundle key, the bundle it came from: `id`, `name`, `tier_id` and `tier`. `null` for a key made for this plugin alone. |
| `activate( $key )`, `check()`, `deactivate()`, `start_trial()` | The same as the buttons on the license page. |

`reason` is one of the codes every purple SDK uses (`no_license`, `expired`, `activation_limit` and so on), and
`message` is purple's own words to show the buyer.

## Each site is one device

A site's device ID is made from its address (`wordpress:` and the home URL without `https://`), so a key with 3
devices works on 3 sites. Sites show by address on the license and the buyer's customer page. When a site moves to a
new address, or a staging copy is made, the license there asks to be activated again, so a copied database doesn't
use a seat it didn't take.

## Releasing an update

In the dashboard, open the product's Updates tab, add a release, and add its zip with the platform **WordPress**. Put
your plugin's folder inside the zip, named the same as on buyers' sites (`my-plugin/`). The optional **Requires
WordPress** field keeps the update from sites on an older version. A product set to update only licensed copies sends
updates only to sites with a working key.

## WordPress.org

WordPress.org doesn't allow license checks or outside updaters in the plugins it hosts. Use purple for the premium
plugin or add-on you sell yourself, and keep the free version on WordPress.org without it.

Docs: [usepurple.dev/docs/guides/platform-wordpress](https://usepurple.dev/docs/guides/platform-wordpress/).
