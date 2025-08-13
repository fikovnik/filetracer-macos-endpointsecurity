#include <EndpointSecurity/EndpointSecurity.h>
#include <bsm/libbsm.h>
#include <dispatch/dispatch.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>

extern char **environ;

static std::atomic<pid_t> g_target_pid{0};
static std::atomic<bool> g_done{false};

static inline pid_t pid_from_audit_token(const audit_token_t &tok) {
  pid_t pid = 0;
  audit_token_to_au32(tok, nullptr, nullptr, nullptr, nullptr, nullptr, &pid,
                      nullptr, nullptr);
  return pid;
}

static std::string token_to_path(const es_string_token_t &tok) {
  if (!tok.length || !tok.data)
    return std::string{};
  return std::string(reinterpret_cast<const char *>(tok.data), tok.length);
}

static void print_path_line(const char *kind, const std::string &path) {
  if (!path.empty()) {
    // One line per event, simple to parse
    std::cout << kind << "\t" << path << std::endl;
  }
}

static const es_file_t *file_from_event(const es_message_t *msg) {
  switch (msg->event_type) {
  case ES_EVENT_TYPE_NOTIFY_OPEN:
    return msg->event.open.file;
  case ES_EVENT_TYPE_NOTIFY_CLOSE:
    return msg->event.close.target;
  case ES_EVENT_TYPE_NOTIFY_UNLINK:
    return msg->event.unlink.target;
  case ES_EVENT_TYPE_NOTIFY_FCNTL:
    return msg->event.fcntl.target;
  case ES_EVENT_TYPE_NOTIFY_SETMODE:
    return msg->event.setmode.target;
  case ES_EVENT_TYPE_NOTIFY_SETOWNER:
    return msg->event.setowner.target;
  case ES_EVENT_TYPE_NOTIFY_STAT:
    return msg->event.stat.target;
  case ES_EVENT_TYPE_NOTIFY_TRUNCATE:
    return msg->event.truncate.target;
  case ES_EVENT_TYPE_NOTIFY_UTIMES:
    return msg->event.utimes.target;
  case ES_EVENT_TYPE_NOTIFY_GETATTRLIST:
    return msg->event.getattrlist.target;
  case ES_EVENT_TYPE_NOTIFY_SETATTRLIST:
    return msg->event.setattrlist.target;
  case ES_EVENT_TYPE_NOTIFY_ACCESS:
    return msg->event.access.target;
  default:
    return nullptr;
  }
}

static const char *kind_from_event(const es_message_t *msg) {
  switch (msg->event_type) {
  case ES_EVENT_TYPE_NOTIFY_OPEN:
    return "open";
  case ES_EVENT_TYPE_NOTIFY_CLOSE:
    return "close";
  case ES_EVENT_TYPE_NOTIFY_UNLINK:
    return "unlink";
  case ES_EVENT_TYPE_NOTIFY_STAT:
    return "stat";
  case ES_EVENT_TYPE_NOTIFY_ACCESS:
    return "access";
  case ES_EVENT_TYPE_NOTIFY_TRUNCATE:
    return "truncate";
  case ES_EVENT_TYPE_NOTIFY_SETMODE:
    return "chmod";
  case ES_EVENT_TYPE_NOTIFY_SETOWNER:
    return "chown";
  case ES_EVENT_TYPE_NOTIFY_GETATTRLIST:
    return "getattr";
  case ES_EVENT_TYPE_NOTIFY_SETATTRLIST:
    return "setattr";
  case ES_EVENT_TYPE_NOTIFY_FCNTL:
    return "fcntl";
  case ES_EVENT_TYPE_NOTIFY_UTIMES:
    return "utimes";
  default:
    return "other";
  }
}

static void es_handler(es_client_t *client, const es_message_t *msg) {
  if (!msg || !msg->process)
    return;

  const pid_t pid = pid_from_audit_token(msg->process->audit_token);
  if (pid != g_target_pid.load(std::memory_order_relaxed))
    return;

  const es_file_t *f = file_from_event(msg);
  if (f) {
    std::string path = token_to_path(f->path);
    print_path_line(kind_from_event(msg), path);
    return;
  }

  switch (msg->event_type) {
  case ES_EVENT_TYPE_NOTIFY_RENAME: {
    const es_file_t *src = msg->event.rename.source;
    if (src)
      print_path_line("rename_src", token_to_path(src->path));
    const es_string_token_t newp =
        msg->event.rename.destination.new_path.filename; // TODO: missing dir
    if (newp.length)
      print_path_line("rename_dst", token_to_path(newp));
    break;
  }
  case ES_EVENT_TYPE_NOTIFY_CREATE: {
    const es_string_token_t newp =
        msg->event.create.destination.new_path.filename; // TODO: missing dir`
    if (newp.length)
      print_path_line("create", token_to_path(newp));
    break;
  }
  case ES_EVENT_TYPE_NOTIFY_LINK: {
    const es_file_t *src = msg->event.link.source;
    if (src)
      print_path_line("link_src", token_to_path(src->path));
    const es_string_token_t newp =
        msg->event.link.target_filename; // TODO: missing target_dir
    if (newp.length)
      print_path_line("link_new", token_to_path(newp));
    break;
  }
  default:
    break;
  }
}

static pid_t launch_child(char *prog, char **argv) {
  posix_spawnattr_t attr{};
  posix_spawnattr_init(&attr);

  pid_t child = 0;
  int rc =
      posix_spawn(&child, prog, /*file_actions=*/nullptr, &attr, argv, environ);
  posix_spawnattr_destroy(&attr);

  if (rc != 0) {
    std::cerr << "posix_spawn failed: " << strerror(rc) << std::endl;
    return -1;
  }
  return child;
}

static void wait_child_and_quit(pid_t child, es_client_t *client) {
  int status = 0;
  (void)waitpid(child, &status, 0);

  g_done.store(true);
  if (client) {
    es_delete_client(client);
  }

  dispatch_async(dispatch_get_main_queue(), ^{
    exit(WIFEXITED(status) ? WEXITSTATUS(status) : 1);
  });
}

int main(int argc, char **argv) {
  if (argc < 2) {
    std::cerr << "Usage: " << argv[0] << " <program> [args...]\n";
    return 2;
  }

  // 1. create ES client
  es_client_t *client = nullptr;
  es_new_client_result_t newres =
      es_new_client(&client, ^(es_client_t *c, const es_message_t *msg) {
        es_handler(c, msg);
      });

  if (newres != ES_NEW_CLIENT_RESULT_SUCCESS) {
    std::cerr << "es_new_client failed: " << newres
              << " (did you sign with the EndpointSecurity entitlement?)"
              << std::endl;
    return 1;
  }

  // 2. subscribe to a set of notify events
  const es_event_type_t events[] = {
      ES_EVENT_TYPE_NOTIFY_OPEN,        ES_EVENT_TYPE_NOTIFY_CLOSE,
      ES_EVENT_TYPE_NOTIFY_UNLINK,      ES_EVENT_TYPE_NOTIFY_STAT,
      ES_EVENT_TYPE_NOTIFY_ACCESS,      ES_EVENT_TYPE_NOTIFY_TRUNCATE,
      ES_EVENT_TYPE_NOTIFY_SETMODE,     ES_EVENT_TYPE_NOTIFY_SETOWNER,
      ES_EVENT_TYPE_NOTIFY_GETATTRLIST, ES_EVENT_TYPE_NOTIFY_SETATTRLIST,
      ES_EVENT_TYPE_NOTIFY_UTIMES,      ES_EVENT_TYPE_NOTIFY_RENAME,
      ES_EVENT_TYPE_NOTIFY_CREATE,      ES_EVENT_TYPE_NOTIFY_LINK,
  };

  if (es_subscribe(client, events, sizeof(events) / sizeof(events[0])) !=
      ES_RETURN_SUCCESS) {
    std::cerr << "es_subscribe failed" << std::endl;
    es_delete_client(client);
    return 1;
  }

  // 3. launch target
  pid_t child = launch_child(argv[1], &argv[1]);
  if (child <= 0) {
    es_delete_client(client);
    return 1;
  }
  g_target_pid.store(child, std::memory_order_relaxed);

  // 4. Wait
  std::thread waiter(wait_child_and_quit, child, client);
  waiter.detach();

  // 5. Run CF/dispatch main loop so ES callbacks get delivered
  dispatch_main();
  return 0;
}
