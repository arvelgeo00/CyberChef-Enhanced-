/**
 * Loads operation modules on behalf of a ChefWorker when the app is opened from disk.
 *
 * Browsers don't let a worker import scripts from file:// URLs, but they do let the page load them.
 * The production build wraps each module in a function. In the page, the wrapper doesn't run the
 * module but hands over its source, which the worker can then import.
 *
 * @license Apache-2.0
 */

const sources = {};

/**
 * @param {string} module - The module's name
 * @returns {Promise<string>} The module's source code
 */
function getModuleSource(module) {
    if (!sources[module]) {
        sources[module] = new Promise((resolve, reject) => {
            const script = document.createElement("script");
            script.src = `modules/${encodeURIComponent(module)}.js`;
            script.onload = () => {
                script.remove();
                const source = window.chefModules && window.chefModules[module];
                if (source) {
                    delete window.chefModules[module];
                    resolve(source);
                } else {
                    reject(new Error(`The ${module} module is not valid.`));
                }
            };
            script.onerror = () => {
                script.remove();
                reject(new Error(`Could not load the ${module} module. Make sure that the whole zip file was extracted, along with the 'modules' folder.`));
            };
            document.head.appendChild(script);
        });
        // Let the next request try again
        sources[module].catch(() => {
            delete sources[module];
        });
    }
    return sources[module];
}


/**
 * Answers a ChefWorker's request for a module.
 *
 * @param {Worker} worker
 * @param {string} module
 */
export async function sendModule(worker, module) {
    const data = {module};
    try {
        data.source = await getModuleSource(module);
    } catch (err) {
        data.error = err.message;
    }
    worker.postMessage({action: "moduleSource", data});
}
